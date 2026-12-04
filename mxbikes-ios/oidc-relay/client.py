#!/usr/bin/env python3
"""Fetch an approved native input bundle, run pinned native build, return private results."""
import concurrent.futures,http.client,io,json,os,platform,re,shutil,stat,subprocess,sys,time,traceback,zipfile
import socket
import threading
import ssl
from pathlib import Path,PurePosixPath
import urllib.parse,urllib.request
from transport import *
class Blocked(RuntimeError):pass
def say(s):print("MXB_NATIVE_RELAY "+s,flush=True)
ROOT=Path(os.environ["RUNNER_TEMP"])/"mxb-native-private"
WORK=ROOT/"work"
TEMP=ROOT/"runtime"
OUT=TEMP/"mxb-live-output"
STATUS=ROOT/"status.json"
LOG=ROOT/"native-session.log"
MAX_RETURN=20*1024**2
MAX_LOG=4*1024**2
INSTALLER_SIZE=2379994783
INSTALLER_SHA="a4c688dab24ab5499171d1416649b109a39b8cd6e82892055db382ea852c0ab0"
INSTALLER_URLS=("https://www.mx-bikes.com/downloads/mxbikes-beta21e.exe","https://betas.mxb-mods.com/files/mxbikes-beta21e.exe")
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
STATUS_LOCK=threading.RLock()
def status(**fields):
    with STATUS_LOCK:
        old=json.loads(STATUS.read_text()) if STATUS.exists() else {}
        old.update(fields)
        pending=STATUS.with_suffix(".tmp")
        pending.write_text(json.dumps(old,indent=2)+"\n")
        pending.replace(STATUS)
def acquire_installer(dest, *, report_progress=True):
    from publisher_installer import acquire
    # Only the public-source result is safe to print. In production, retain
    # attempt diagnostics locally and return them with the private status.
    def record(message):
        status(installer_last_attempt=message)
        if report_progress:
            say("installer_attempt="+message)
    try:
        result=acquire(dest,report=record)
        status(installer_verified=True,installer_source=result["source"])
        return result
    except Exception:
        status(installer_verified=False)
        raise


def extract_zip(archive, dest, limit, expected=None):
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        names = set()
        total = 0
        for item in z.infolist():
            p = PurePosixPath(item.filename)
            if (p.is_absolute() or ".." in p.parts or "\\" in item.filename
                or not p.parts or stat.S_ISLNK(item.external_attr >> 16)):
                raise Blocked("unsafe archive member")
            if not item.is_dir():
                if item.filename in names:
                    raise Blocked("duplicate archive member")
                names.add(item.filename)
                total += item.file_size
        if total > limit or (expected is not None and names != set(expected)):
            raise Blocked("archive manifest or extraction budget invalid")
        z.extractall(dest)


def execute(*, report_verdict=True):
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
    if report_verdict:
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


def oidc(*, report_stage=None):
    def diagnostic(stage):
        if report_stage is not None:
            report_stage(stage)

    try:
        endpoint=os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        token=os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    except KeyError:
        diagnostic("oidc_env_missing")
        raise
    try:
        ep=urllib.parse.urlsplit(endpoint)
    except ValueError:
        diagnostic("oidc_endpoint_guard")
        raise
    if ep.scheme!="https" or not (ep.hostname=="token.actions.githubusercontent.com" or (ep.hostname or "").endswith(".actions.githubusercontent.com")):
        diagnostic("oidc_endpoint_guard")
        raise Blocked("identity endpoint invalid")
    query=urllib.parse.parse_qsl(ep.query,keep_blank_values=True)+[("audience",AUDIENCE)]
    c=http.client.HTTPSConnection(ep.netloc,timeout=20)
    try:
        c.request("GET",ep.path+"?"+urllib.parse.urlencode(query),headers={"Authorization":"Bearer "+token})
        r=c.getresponse()
        if r.status!=200:
            diagnostic("oidc_http_non_200")
            raise Blocked("OIDC issuance failed")
        return json.loads(r.read(16384))["value"]
    except socket.gaierror:
        diagnostic("oidc_dns")
        raise
    except ssl.SSLCertVerificationError:
        diagnostic("oidc_tls_certificate")
        raise
    finally:c.close()
class Client:
    def __init__(self):
        url=os.environ["RELAY_URL"]
        self.session=os.environ["RELAY_SESSION"]
        if not TUNNEL.fullmatch(url) or not HEX.fullmatch(self.session):raise Blocked("invalid relay origin/session")
        self.origin=urllib.parse.urlsplit(url).netloc
        self.private=x25519.X25519PrivateKey.generate()
        self.key=derive(self.private,unb64(os.environ["RELAY_KEY"]),self.session)
    def post(self,path,payload=b"",initial=False,limit=65536):
        body=seal(self.key,self.session,path,"request",payload)
        if initial:body=pub(self.private)+body
        deadline=time.monotonic()+(90 if initial else 180)
        while time.monotonic()<deadline:
            c=http.client.HTTPSConnection(self.origin,timeout=100)
            try:
                c.request("POST",path,body=body,headers={"Content-Type":"application/octet-stream","Cache-Control":"no-store","Connection":"close"})
                r=c.getresponse()
                if r.status==200:
                    data=r.read(limit+29)
                    if len(data)>limit+28:raise Blocked("encrypted response too large")
                    return open_box(self.key,self.session,path,"response",data)
                if r.status not in (403,429,502,503,504,520,522,524) or (r.status==403 and not initial):
                    raise Blocked("relay request refused (HTTP %d)"%r.status)
            except (OSError,http.client.HTTPException):
                pass
            finally:c.close()
            time.sleep(2)
        raise Blocked("relay transfer retry deadline")
    def control(self,path,payload=b"",initial=False):
        return json.loads(self.post(path,payload,initial))
    def fetch(self,root,*,report_sizes=True,report_stage=None):
        if report_stage is not None:
            report_stage("oidc_issue")
        identity=oidc(report_stage=report_stage)
        if report_stage is not None:
            report_stage("relay_open")
        m=self.control("/open",raw({"identity":identity,"session":self.session}),True)
        if report_stage is not None:
            report_stage("input_transfer")
        if set(m)!=set(LIMITS):raise Blocked("manifest slots invalid")
        # Pipeline a bounded number of chunks; each connection is encrypted
        # independently and results are written in offset order.
        # Synthetic proof retains exactly the same protocol and manifest.
        for slot,entry in m.items():
            size=entry["size"]
            if type(size) is not int or not 0<size<=LIMITS[slot] or not HEX.fullmatch(entry["sha256"]):raise Blocked("input manifest invalid")
            dst=root/(slot+".zip")
            started=time.monotonic()
            offsets=iter(range(0,size,CHUNK))
            def receive(offset):
                data=self.post(f"/get/{slot}/{offset}",limit=CHUNK)
                if len(data)!=min(CHUNK,size-offset):raise Blocked("chunk length mismatch")
                return data
            with dst.open("xb") as f, concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                import collections
                pending=collections.deque()
                for offset in offsets:
                    pending.append(pool.submit(receive,offset))
                    if len(pending)==4:
                        break
                while pending:
                    f.write(pending.popleft().result())
                    offset=next(offsets,None)
                    if offset is not None:
                        pending.append(pool.submit(receive,offset))
            if digest(dst)!=entry["sha256"]:raise Blocked("input digest mismatch")
            elapsed=round(time.monotonic()-started,3)
            if report_sizes:
                say("verified slot="+slot+" bytes="+str(size)+" seconds="+str(elapsed))
            elif STATUS.exists():
                # Each slot's timing goes only to the encrypted result.
                recorded=json.loads(STATUS.read_text()).get("transfer_seconds",{})
                recorded[slot]=elapsed
                status(transfer_seconds=recorded)
    def send_results(self):
        bundle=io.BytesIO()
        with zipfile.ZipFile(bundle,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for name,data in result_files().items():z.writestr(name,data)
        payload=bundle.getvalue()
        if not 0<len(payload)<=MAX_RESULT:raise Blocked("result limit")
        m={"size":len(payload),"sha256":hashlib.sha256(payload).hexdigest()}
        if not self.control("/result-start",raw(m)).get("ok"):raise Blocked("result rejected")
        for offset in range(0,len(payload),CHUNK):
            chunk=payload[offset:offset+CHUNK]
            if self.control(f"/result/{offset}",chunk).get("offset")!=offset+len(chunk):raise Blocked("result acknowledgement mismatch")
        if not self.control("/complete").get("ok"):raise Blocked("result completion rejected")
        say("encrypted results delivered")
def main(*, delivery_only=False):
    """Run native validation and optionally expose only the delivery outcome."""
    if platform.system()!="Darwin" or platform.machine()!="arm64":raise Blocked("native Apple Silicon required")
    ROOT.mkdir(mode=0o700);WORK.mkdir();TEMP.mkdir();OUT.mkdir()
    status(prepared=False,executed=False)
    received=ROOT/"received";received.mkdir()
    publisher=WORK/"native-publisher";publisher.mkdir()
    client=Client()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        installer=pool.submit(acquire_installer,publisher/"publisher-beta21e.exe",
                              report_progress=not delivery_only)
        client.fetch(received,report_sizes=not delivery_only)
        rc=1
        try:
            # The full source tree contains arm64-lab -> ..; copying it
            # recursively follows that link back into mxbikes-ios. The native
            # resume compiler and audit consume only the runtime directory.
            source=Path(os.environ["GITHUB_WORKSPACE"])/"runtime-source/mxbikes-ios/runtime"
            target=WORK/"arm64-lab/mxbikes-ios/runtime"
            if source.is_symlink() or not source.is_dir():
                raise Blocked("pinned native runtime source unavailable")
            if any(p.is_symlink() for p in source.rglob("*")):
                raise Blocked("unexpected symlink within native runtime")
            shutil.copytree(source,target,symlinks=True)
            if not delivery_only:
                say("pinned native runtime staged without recursive source links")
            extract_zip(received/"harness.zip",WORK/"private-harness",32*1024**2,SPARSE)
            for slot,target in (("aot","arm64-lab/mxbikes-ios/generated-ios-aot"),("state","native-slice"),("compat","native-compat")):
                extract_zip(received/(slot+".zip"),WORK/target,6*1024**3)
            installer.result(timeout=600)
            status(prepared=True,transfer_verified=True)
            if not delivery_only:
                say("private input bundle validated; native build starting")
            execute(report_verdict=not delivery_only)
            rc=0
        except Exception:
            with LOG.open("ab") as f:f.write(traceback.format_exc().encode())
            status(native_or_prepare_failure=True)
        client.send_results()
        return 0 if delivery_only else rc
if __name__=="__main__":
    try:sys.exit(main())
    except Exception:
        say("failed before result delivery; private diagnostics withheld")
        sys.exit(1)
