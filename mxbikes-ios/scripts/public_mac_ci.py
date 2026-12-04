#!/usr/bin/env python3
"""Owner-controlled public CI transport. No private source or assets in this
repository, no public artifact/cache upload, no private runner fallback."""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import zipfile

VAULT = "NyerahMT/ReflexBuildInput"
PIN = "00ef72e26c1519525c07e7dea3045a8e998d0974"
RESULT_BRANCH = "mxb-public-mac-results"
INPUTS = {
    "private-game-aot-retained-v1": "arm64-lab/mxbikes-ios/generated-ios-aot",
    "native-game-session-extended-v3": "native-slice",
    "native-compat-settings-v1": "native-compat",
    "publisher-beta21e-verified-installer-v1": "native-publisher",
}
SPARSE = [
    "diagnostics/mxb_public_mac_execute.sh",
    "diagnostics/mxb_ios_native_session.c",
    "diagnostics/mxb_ios_compat_audio.h",
    "diagnostics/mxb_ios_compat_batch.h",
    "diagnostics/mxb_ios_compat_fbo.h",
    "diagnostics/mxb_ios_compat_shader.h",
    "diagnostics/mxb_ios_compat_winfiles.h",
    "diagnostics/mxb_ios_compat_runtime_extra.h",
    "diagnostics/mxb_ios_compat_fixed.h",
    "diagnostics/mxb_ios_compat_platform_extra.h",
    "diagnostics/mxb_ios_compat_offscreen.h",
    "diagnostics/mxb_ios_compat_buffers.h",
    "diagnostics/mxb_ios_shader_translate.py",
    "diagnostics/mxb_ios_compat_generate.py",
    "diagnostics/mxb_ios_session_imports.py",
    "diagnostics/mxb_ios_blocker_audit.py",
    "local-tools/mxb_gl_shader.py",
    "local-tools/mxb_real_wgl.py",
    "diagnostics/mxb_ios_native_frame.m",
    "diagnostics/mxb_ios_stage_assets.py",
    "local-tools/mxb_publisher_assets.py",
    "local-tools/mxb_standalone_file_metadata.py",
]
ROOT = Path(os.environ["RUNNER_TEMP"]) / "mxb-isolated-validation"
WORK = ROOT / "work"
TEMP = ROOT / "runtime"
OUT = TEMP / "mxb-live-output"
STATUS = ROOT / "status.json"
LOG = ROOT / "native-session.log"
MAX_RETURN = 20 * 1024 * 1024
MAX_LOG = 4 * 1024 * 1024

class Blocked(RuntimeError):
    pass

def status(**fields):
    old = json.loads(STATUS.read_text()) if STATUS.exists() else {}
    old.update(fields)
    STATUS.write_text(json.dumps(old, indent=2) + "\n")

def say(message):
    # Only static, authored stage messages and integer status codes.
    print("PUBLIC_MAC_CI " + message, flush=True)

def token_required():
    if not os.environ.get("GH_TOKEN"):
        raise Blocked("private token is not configured")

def api(path, method="GET", data=None, dest=None, missing_ok=False):
    if not path.startswith("repos/" + VAULT):
        raise Blocked("API destination outside private vault")
    cmd = ["gh", "api", "--method", method, path]
    payload = None
    if data is not None:
        cmd += ["--input", "-"]
        payload = json.dumps(data, separators=(",", ":")).encode()
    if dest is not None:
        with dest.open("wb") as f:
            p = subprocess.run(cmd, input=payload, stdout=f, stderr=subprocess.PIPE)
        if p.returncode:
            dest.unlink(missing_ok=True)
            raise Blocked("private artifact download failed")
        return
    p = subprocess.run(cmd, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode:
        if missing_ok and b"HTTP 404" in p.stderr:
            return None
        raise Blocked("private repository API request failed; check token permissions")
    return json.loads(p.stdout)

def quiet(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    if p.returncode:
        raise Blocked("private sparse checkout failed")

def fetch_inputs():
    for name, relative in INPUTS.items():
        data = api(f"repos/{VAULT}/actions/artifacts?name={name}&per_page=100")
        matches = [a for a in data.get("artifacts", [])
                   if a.get("name") == name and not a.get("expired")]
        if not matches:
            raise Blocked("required retained private artifact unavailable")
        selected = max(matches, key=lambda a: (a["created_at"], a["id"]))
        archive = ROOT / "input.zip"
        api(f"repos/{VAULT}/actions/artifacts/{int(selected['id'])}/zip", dest=archive)
        digest = selected.get("digest")
        if digest and digest.startswith("sha256:"):
            with archive.open("rb") as f:
                actual = hashlib.file_digest(f, "sha256").hexdigest()
            if actual != digest[7:]:
                raise Blocked("private artifact integrity mismatch")
        target = WORK / relative
        target.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as z:
            if sum(i.file_size for i in z.infolist()) > 6 * 1024**3:
                raise Blocked("private artifact exceeds extraction budget")
            for info in z.infolist():
                p = PurePosixPath(info.filename)
                if p.is_absolute() or ".." in p.parts or "\\" in info.filename:
                    raise Blocked("unsafe archive entry")
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise Blocked("archive symlinks are not permitted")
            z.extractall(target)
        archive.unlink()
        say("retained input staged")
    status(inputs_staged=True)

def prepare():
    if ROOT.exists():
        raise Blocked("temporary workspace already exists")
    ROOT.mkdir(mode=0o700)
    WORK.mkdir()
    TEMP.mkdir()
    status(prepared=False, executed=False, published=False)
    token_required()
    metadata = api(f"repos/{VAULT}")
    if metadata.get("private") is not True:
        raise Blocked("input vault is not private")
    # Verify both access classes before copying any private content.
    api(f"repos/{VAULT}/commits/{PIN}")
    api(f"repos/{VAULT}/actions/artifacts?per_page=1")
    if metadata.get("permissions", {}).get("push") is False:
        raise Blocked("private result write access missing")
    if subprocess.check_output(["uname", "-m"], text=True).strip() != "arm64":
        raise Blocked("runner is not native ARM64")
    public_src = Path(os.environ["GITHUB_WORKSPACE"]) / "mxbikes-ios"
    shutil.copytree(public_src, WORK / "arm64-lab/mxbikes-ios",
                    ignore=shutil.ignore_patterns("generated-ios-aot", ".git", "__pycache__"))
    harness = WORK / "private-harness"
    harness.mkdir()
    quiet(["git", "init", "-q"], harness)
    quiet(["git", "remote", "add", "origin", f"https://github.com/{VAULT}.git"], harness)
    quiet(["git", "config", "credential.helper", "!gh auth git-credential"], harness)
    quiet(["git", "config", "remote.origin.promisor", "true"], harness)
    quiet(["git", "config", "remote.origin.partialclonefilter", "blob:none"], harness)
    quiet(["git", "sparse-checkout", "init", "--no-cone"], harness)
    quiet(["git", "sparse-checkout", "set", "--no-cone", *["/" + p for p in SPARSE]], harness)
    quiet(["git", "fetch", "--depth=1", "--filter=blob:none", "origin", PIN], harness)
    quiet(["git", "checkout", "--detach", "FETCH_HEAD"], harness)
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=harness, text=True).strip() != PIN:
        raise Blocked("private harness revision mismatch")
    if not all((harness / p).is_file() for p in SPARSE):
        raise Blocked("private harness incomplete")
    shutil.rmtree(harness / ".git")
    say("pinned private harness staged")
    fetch_inputs()
    status(prepared=True, private_pin=PIN)
    say("prepare complete")

def execute():
    if not STATUS.exists() or not json.loads(STATUS.read_text()).get("prepared"):
        raise Blocked("private inputs not prepared")
    home = ROOT / "home"
    tmp = ROOT / "tmp"
    home.mkdir()
    tmp.mkdir()
    # No private token, GitHub token, Actions command files, artifact
    # credentials, or public workspace paths passed to the game process.
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "RUNNER_TEMP": str(TEMP),
        "MXB_WORKSPACE": str(WORK),
        "HOMEBREW_NO_AUTO_UPDATE": "1",
        "HOMEBREW_NO_ANALYTICS": "1",
        "LANG": "en_US.UTF-8",
    }
    with LOG.open("wb") as f:
        rc = subprocess.run(["/bin/bash", str(WORK / "private-harness/diagnostics/mxb_public_mac_execute.sh")],
                            cwd=WORK, env=env, stdout=f, stderr=subprocess.STDOUT).returncode
    status(executed=True, native_exit=rc)
    say(f"native process exit={int(rc)}; details withheld from public logs")
    if rc:
        raise Blocked("native build or execution failed; private log retained")

def result_files():
    files = {"status.json": STATUS.read_bytes()}
    if LOG.exists():
        with LOG.open("rb") as f:
            f.seek(max(0, LOG.stat().st_size - MAX_LOG))
            files["native-session.log"] = f.read(MAX_LOG)
    remaining = MAX_RETURN - sum(map(len, files.values()))
    patterns = ("*.png", "blocker-roadmap.md", "native-service-audit.tsv",
                "native-terminal-audit.tsv", "blocker-roadmap.json")
    if OUT.is_dir():
        for pattern in patterns:
            for p in sorted(OUT.glob(pattern)):
                if not p.is_file() or p.is_symlink() or p.stat().st_size > remaining:
                    continue
                files[p.name] = p.read_bytes()
                remaining -= len(files[p.name])
    return files

def publish():
    if not STATUS.exists():
        say("nothing to publish")
        return
    meta = json.loads(STATUS.read_text())
    if not meta.get("prepared"):
        say("prepare did not complete; no private game output to publish")
        return
    token_required()
    if api(f"repos/{VAULT}").get("private") is not True:
        raise Blocked("result destination is not private")
    run_id = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    prefix = f"runs/{run_id}-{attempt}"
    ref = api(f"repos/{VAULT}/git/ref/heads/{RESULT_BRANCH}", missing_ok=True)
    parent = ref["object"]["sha"] if ref else None
    tree = []
    for name, raw in result_files().items():
        blob = api(f"repos/{VAULT}/git/blobs", "POST", {
            "content": base64.b64encode(raw).decode("ascii"), "encoding": "base64"
        })
        tree.append({"path": f"{prefix}/{name}", "mode": "100644",
                     "type": "blob", "sha": blob["sha"]})
    payload = {"tree": tree}
    if parent:
        payload["base_tree"] = api(f"repos/{VAULT}/git/commits/{parent}")["tree"]["sha"]
    new_tree = api(f"repos/{VAULT}/git/trees", "POST", payload)["sha"]
    commit = api(f"repos/{VAULT}/git/commits", "POST", {
        "message": f"[skip ci] Public Mac validation {run_id}-{attempt}",
        "tree": new_tree, "parents": [parent] if parent else []
    })["sha"]
    if parent:
        api(f"repos/{VAULT}/git/refs/heads/{RESULT_BRANCH}", "PATCH",
            {"sha": commit, "force": False})
    else:
        api(f"repos/{VAULT}/git/refs", "POST",
            {"ref": f"refs/heads/{RESULT_BRANCH}", "sha": commit})
    status(published=True)
    say("private result commit published; no public artifacts")

def main():
    action = sys.argv[1]
    if action == "cleanup":
        if ROOT.exists():
            shutil.rmtree(ROOT)
        say("temporary workspace removed")
        return
    try:
        {"prepare": prepare, "execute": execute, "publish": publish}[action]()
    except Blocked as exc:
        say("blocked: " + str(exc))
        sys.exit(1)
    except Exception:
        # Tracebacks can include private paths, payloads or API responses.
        say("failed: internal transport error (details withheld)")
        sys.exit(1)

if __name__ == "__main__":
    main()
