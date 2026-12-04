#!/usr/bin/env python3
"""One-shot, owner-controlled Windows -> public Mac test transport.

The rendezvous is public metadata only. GitHub OIDC authenticates the exact
private self-hosted workflow; ephemeral X25519 + AES-GCM encrypts the JWT,
inputs, acknowledgements and results end to end. Cloudflare sees ciphertext
only. Neither repository credential leaves its own runner; no public game
artifacts/cache, no public runner secret, no persistent tunnel.
"""
import base64
import concurrent.futures
import hashlib
import http.server
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PUBLIC = "NyerahMT/ARM64-Lab"
PUBLIC_ID = "1421708579"
PUBLIC_BRANCH = "mxbikes/free-mac-ci"
VAULT = "NyerahMT/ReflexBuildInput"
VAULT_ID = "1405005721"
OWNER_ID = "68287092"
SENDER_BRANCH = "mxb-local-mac-relay"
SENDER_WORKFLOW = f"{VAULT}/.github/workflows/mxbikes-local-mac-relay.yml@refs/heads/{SENDER_BRANCH}"
RENDEZVOUS_BRANCH = "mxbikes/relay-rendezvous"
RENDEZVOUS_FILE = "mxb-relay-rendezvous.json"
RESULT_BRANCH = "mxb-public-mac-results"
PIN = "00ef72e26c1519525c07e7dea3045a8e998d0974"
ARTIFACTS = {
    "aot": (15764968774, "private-game-aot-retained-v1", 128 * 1024**2),
    "state": (15775316496, "native-game-session-extended-v3", 1024**3),
    "compat": (15753105488, "native-compat-settings-v1", 128 * 1024**2),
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
LIMITS = {"harness": 16 * 1024**2, **{k: v[2] for k, v in ARTIFACTS.items()}}
INSTALLER_SIZE = 2379994783
INSTALLER_SHA = "a4c688dab24ab5499171d1416649b109a39b8cd6e82892055db382ea852c0ab0"
INSTALLER_URLS = (
    "https://www.mx-bikes.com/downloads/mxbikes-beta21e.exe",
    "https://betas.mxb-mods.com/files/mxbikes-beta21e.exe",
)
CHUNK = 8 * 1024**2
MAX_RESULTS = 24 * 1024**2
ISSUER = "https://token.actions.githubusercontent.com"
HEX = re.compile(r"^[0-9a-f]{64}$")
TUNNEL = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
ALLOWED_RESULT_NAMES = {"status.json", "native-session.log", "blocker-roadmap.md",
                        "blocker-roadmap.json", "native-service-audit.tsv",
                        "native-terminal-audit.tsv"}

class Blocked(RuntimeError):
    pass

def say(msg):
    print("MXB_ENCRYPTED_RELAY " + msg, flush=True)

def raw_json(obj):
    return json.dumps(obj, separators=(",", ":")).encode()

def b64(data):
    return base64.b64encode(data).decode("ascii")

def unb64(data):
    return base64.b64decode(data, validate=True)

def b64url(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))

def hash_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise Blocked("insecure download redirect refused")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            # Explicitly never forward an Authorization header after redirect.
            redirected.remove_header("Authorization")
        return redirected

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def request(url, *, data=None, token=None, method="GET", accept="application/json"):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise Blocked("non-HTTPS request refused")
    req = urllib.request.Request(url, data=data, method=method, headers={
        "User-Agent": "NyerahWorks-native-validation", "Accept": accept,
        "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28",
    })
    if token:
        req.add_unredirected_header("Authorization", "Bearer " + token)
    return req

def github(repo, path="", *, token=None, method="GET", data=None, missing=False):
    if repo not in (PUBLIC, VAULT) or (repo == VAULT and not token):
        raise Blocked("repository transport scope violated")
    url = f"https://api.github.com/repos/{repo}" + ("/" + path if path else "")
    req = request(url, token=token, method=method,
                  data=raw_json(data) if data is not None else None,
                  accept="application/vnd.github+json")
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=45) as r:
            raw = r.read(32 * 1024**2 + 1)
    except urllib.error.HTTPError as e:
        if missing and e.code == 404:
            return None
        raise Blocked("GitHub API rejected a scoped request (HTTP %d)" % e.code)
    if len(raw) > 32 * 1024**2:
        raise Blocked("API response exceeds budget")
    return json.loads(raw) if raw.strip() else {}

def download(url, dest, limit, token=None):
    req = request(url, token=token, accept="application/octet-stream")
    size = 0
    sha = hashlib.sha256()
    try:
        with urllib.request.build_opener(HTTPSOnly()).open(req, timeout=120) as r, dest.open("xb") as f:
            while True:
                chunk = r.read(1024**2)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise Blocked("download exceeds authorized budget")
                sha.update(chunk)
                f.write(chunk)
        if not size:
            raise Blocked("empty download")
        return size, sha.hexdigest()
    except Exception:
        dest.unlink(missing_ok=True)
        raise

def acquire_installer(dest):
    for url in INSTALLER_URLS:
        try:
            size, digest = download(url, dest, INSTALLER_SIZE)
            if (size, digest) != (INSTALLER_SIZE, INSTALLER_SHA):
                raise Blocked("publisher package differs from pinned hash")
            say("publisher installer independently verified")
            return
        except Exception:
            dest.unlink(missing_ok=True)
    raise Blocked("verified publisher installer unavailable")

def pub_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)

def derive(private, public, session):
    shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(public))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=session.encode(),
                info=b"nyerah-mxb-relay-v1").derive(shared)

def seal(key, session, path, direction, payload):
    nonce = os.urandom(12)
    aad = (session + "|" + direction + "|" + path).encode()
    return nonce + AESGCM(key).encrypt(nonce, payload, aad)

def unseal(key, session, path, direction, payload):
    if len(payload) < 28:
        raise Blocked("invalid encrypted envelope")
    aad = (session + "|" + direction + "|" + path).encode()
    return AESGCM(key).decrypt(payload[:12], payload[12:], aad)

def oidc_token(audience):
    endpoint = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    target = urllib.parse.urlsplit(endpoint)
    if target.scheme != "https" or not (
        target.hostname == "token.actions.githubusercontent.com" or
        (target.hostname or "").endswith(".actions.githubusercontent.com")
    ):
        raise Blocked("unexpected GitHub identity endpoint")
    endpoint += ("&" if "?" in endpoint else "?") + urllib.parse.urlencode({"audience": audience})
    req = request(endpoint, token=os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"])
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=30) as r:
        result = json.load(r)
    return result["value"]

def verify_oidc(token, audience):
    a, b, c = token.split(".")
    header, claims = json.loads(b64url(a)), json.loads(b64url(b))
    if header.get("alg") != "RS256":
        raise Blocked("unexpected identity signature type")
    with urllib.request.build_opener(NoRedirect()).open(
        ISSUER + "/.well-known/jwks", timeout=20
    ) as f:
        keys = json.load(f)["keys"]
    matches = [k for k in keys if k.get("kid") == header.get("kid") and k.get("kty") == "RSA"]
    if len(matches) != 1:
        raise Blocked("unknown identity signature key")
    k = matches[0]
    key = rsa.RSAPublicNumbers(int.from_bytes(b64url(k["e"]), "big"),
                               int.from_bytes(b64url(k["n"]), "big")).public_key()
    key.verify(b64url(c), (a + "." + b).encode(), padding.PKCS1v15(), hashes.SHA256())
    expected = {"iss": ISSUER, "aud": audience, "repository": VAULT,
                "repository_id": VAULT_ID, "repository_owner_id": OWNER_ID,
                "ref": "refs/heads/" + SENDER_BRANCH, "workflow_ref": SENDER_WORKFLOW,
                "runner_environment": "self-hosted"}
    if any(str(claims.get(k)) != v for k, v in expected.items()):
        raise Blocked("sender identity or workflow scope mismatch")
    now = time.time()
    if not (int(claims["nbf"]) <= now + 30 and now - 30 < int(claims["exp"])
            and int(claims["iat"]) <= now + 30 and now - int(claims["iat"]) < 600
            and int(claims["exp"]) - int(claims["iat"]) <= 600):
        raise Blocked("identity token expired or outside allowed lifetime")
    if claims.get("event_name") not in ("push", "workflow_dispatch"):
        raise Blocked("sender event not allowed")
    if int(claims["run_id"]) <= 0:
        raise Blocked("invalid sender run identity")

def publish_rendezvous(token, value):
    ref = "heads/" + RENDEZVOUS_BRANCH
    if github(PUBLIC, "git/ref/" + ref, token=token, missing=True) is None:
        github(PUBLIC, "git/refs", token=token, method="POST",
               data={"ref": "refs/" + ref, "sha": os.environ["GITHUB_SHA"]})
    old = github(PUBLIC, "contents/" + RENDEZVOUS_FILE + "?ref=" +
                 urllib.parse.quote(RENDEZVOUS_BRANCH, safe=""), token=token, missing=True)
    body = {"message": "[skip ci] Update temporary native relay rendezvous",
            "branch": RENDEZVOUS_BRANCH, "content": b64(raw_json(value))}
    if old:
        body["sha"] = old["sha"]
    github(PUBLIC, "contents/" + RENDEZVOUS_FILE, token=token,
           method="PUT", data=body)

def discover(expected_sha):
    deadline = time.monotonic() + 480
    while time.monotonic() < deadline:
        try:
            entry = github(PUBLIC, "contents/" + RENDEZVOUS_FILE + "?ref=" +
                           urllib.parse.quote(RENDEZVOUS_BRANCH, safe=""), missing=True)
            if entry:
                v = json.loads(base64.b64decode(entry["content"]))
                if (v.get("version") == 1 and v.get("state") == "ready" and
                    v.get("sha") == expected_sha and v.get("branch") == PUBLIC_BRANCH
                    and time.time() < v.get("expires", 0)
                    and TUNNEL.fullmatch(v.get("url", ""))):
                    run = github(PUBLIC, "actions/runs/" + str(int(v["run"])))
                    if (run.get("head_sha") == expected_sha and
                        run.get("head_branch") == PUBLIC_BRANCH and
                        int(run.get("run_attempt", 1)) == int(v["attempt"]) and
                        run.get("status") == "in_progress" and
                        run.get("event") in ("push", "workflow_dispatch") and
                        len(unb64(v["key"])) == 32):
                        session = v["session"]
                        if HEX.fullmatch(session) and v["audience"] == (
                            "urn:nyerah:mxb-relay:" + str(v["run"]) + ":" +
                            str(v["attempt"]) + ":" + session
                        ):
                            return v
        except (Blocked, ValueError, KeyError, OSError, urllib.error.URLError):
            pass
        time.sleep(4)
    raise Blocked("reviewed public Mac rendezvous not available")

def stage_sender(root, token):
    info = github(VAULT, token=token)
    if info.get("private") is not True or str(info.get("id")) != VAULT_ID:
        raise Blocked("input repository privacy/identity mismatch")
    files = {}
    harness = root / "harness.zip"
    with zipfile.ZipFile(harness, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name in SPARSE:
            data = github(VAULT, "contents/" + name + "?ref=" + PIN, token=token)
            raw = base64.b64decode(data["content"])
            actual = hashlib.sha1(("blob %d\0" % len(raw)).encode() + raw).hexdigest()
            if data.get("sha") != actual or len(raw) > 2 * 1024**2:
                raise Blocked("private harness blob verification failed")
            z.writestr(name, raw)
    files["harness"] = harness
    for slot, (ident, name, limit) in ARTIFACTS.items():
        meta = github(VAULT, f"actions/artifacts/{ident}", token=token)
        if meta.get("name") != name or meta.get("expired"):
            raise Blocked("pinned retained input unavailable")
        dest = root / (slot + ".zip")
        size, digest = download(f"https://api.github.com/repos/{VAULT}/actions/artifacts/{ident}/zip",
                                dest, limit, token)
        if meta.get("digest") and meta["digest"] != "sha256:" + digest:
            raise Blocked("retained artifact digest mismatch")
        files[slot] = dest
        say("private retained input downloaded slot=" + slot + " bytes=" + str(size))
    return files

class Receiver:
    def __init__(self, root, run, attempt):
        self.root = root
        self.session = os.urandom(32).hex()
        self.audience = f"urn:nyerah:mxb-relay:{run}:{attempt}:{self.session}"
        self.private = x25519.X25519PrivateKey.generate()
        self.key = None
        self.start_digest = None
        self.manifest = None
        self.offsets = {}
        self.chunk_hash = {}
        self.lock = threading.Lock()
        self.uploaded = threading.Event()
        self.delivered = threading.Event()
        self.result = None
        self.phase = "receiving"
        self.exit_code = 1

    def reply(self, path, obj):
        return seal(self.key, self.session, path, "response", raw_json(obj))

    def handle(self, path, body):
        with self.lock:
            if path == "/start":
                signature = hashlib.sha256(body).digest()
                if self.key:
                    if self.start_digest != signature:
                        raise Blocked("receiver already has an authenticated sender")
                    return self.reply(path, {"ok": True})
                if len(body) < 60:
                    raise Blocked("invalid initial handshake")
                key = derive(self.private, body[:32], self.session)
                start = json.loads(unseal(key, self.session, path, "request", body[32:]))
                verify_oidc(start["identity"], self.audience)
                manifest = start["manifest"]
                if set(manifest) != set(LIMITS):
                    raise Blocked("unexpected input manifest")
                for slot, m in manifest.items():
                    if not (type(m["size"]) is int and 0 < m["size"] <= LIMITS[slot]
                            and HEX.fullmatch(m["sha256"])):
                        raise Blocked("invalid input manifest entry")
                self.key = key
                self.start_digest = signature
                self.manifest = manifest
                self.offsets = {slot: 0 for slot in manifest}
                say("private Windows workflow identity authenticated")
                return self.reply(path, {"ok": True})
            if not self.key:
                raise Blocked("unauthenticated request")
            payload = unseal(self.key, self.session, path, "request", body)
            if path.startswith("/chunk/"):
                _, _, slot, off = path.split("/")
                if slot not in self.manifest or not off.isdecimal():
                    raise Blocked("unknown input slot")
                offset = int(off)
                size = self.manifest[slot]["size"]
                if offset % CHUNK or not (0 <= offset < size) or len(payload) != min(CHUNK, size - offset):
                    raise Blocked("invalid encrypted chunk")
                digest = hashlib.sha256(payload).digest()
                old = self.chunk_hash.get((slot, offset))
                if old is not None:
                    if old != digest:
                        raise Blocked("retry chunk differs")
                    return self.reply(path, {"offset": self.offsets[slot]})
                if self.uploaded.is_set() or offset != self.offsets[slot]:
                    raise Blocked("out-of-order chunk")
                dest = self.root / (slot + ".zip")
                with dest.open("ab") as f:
                    if f.tell() != offset:
                        raise Blocked("input file position mismatch")
                    f.write(payload)
                self.chunk_hash[(slot, offset)] = digest
                self.offsets[slot] += len(payload)
                if self.offsets[slot] == size:
                    say("encrypted input received slot=" + slot + " bytes=" + str(size))
                return self.reply(path, {"offset": self.offsets[slot]})
            if payload:
                raise Blocked("unexpected command payload")
            if path == "/finish":
                if not self.uploaded.is_set():
                    for slot, m in self.manifest.items():
                        if self.offsets[slot] != m["size"] or hash_file(self.root / (slot + ".zip")) != m["sha256"]:
                            raise Blocked("received input failed integrity check")
                    self.uploaded.set()
                return self.reply(path, {"ok": True})
            if path == "/status":
                return self.reply(path, {"phase": self.phase, "exit": self.exit_code})
            if path == "/result":
                if self.result is None:
                    raise Blocked("result not available")
                return seal(self.key, self.session, path, "response", self.result)
            if path == "/ack":
                if self.result is None:
                    raise Blocked("no result to acknowledge")
                self.delivered.set()
                return self.reply(path, {"ok": True})
            raise Blocked("unknown relay operation")

class RelayServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, receiver):
        self.receiver = receiver
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(("127.0.0.1", 0), RelayHandler)
    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)
    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()
    def handle_error(self, request, address):
        pass

class RelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def setup(self):
        self.request.settimeout(90)
        super().setup()
    def log_message(self, fmt, *args):
        pass
    def send_bytes(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True
    def do_POST(self):
        try:
            if len(self.path) > 120 or self.headers.get("Transfer-Encoding"):
                raise Blocked("invalid request")
            size = int(self.headers.get("Content-Length", "-1"))
            limit = CHUNK + 28 if self.path.startswith("/chunk/") else 65536
            if not 0 < size <= limit:
                raise Blocked("invalid request length")
            body = self.rfile.read(size)
            if len(body) != size:
                raise Blocked("truncated request")
            answer = self.server.receiver.handle(self.path, body)
            self.send_bytes(200, answer)
        except Exception:
            try:
                self.send_bytes(403, b"relay request refused")
            except Exception:
                pass
    def do_GET(self):
        self.send_bytes(404, b"not found")

def tunnel_url(process, log):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        match = TUNNEL.search(log.read_text(errors="replace"))
        if match:
            return match.group()
        time.sleep(1)
    raise Blocked("temporary encrypted transport endpoint unavailable")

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

def receive():
    import public_mac_ci as ci
    if ci.PIN != PIN or ci.SPARSE != SPARSE:
        raise Blocked("private harness manifest changed")
    if os.environ.get("GITHUB_REPOSITORY") != PUBLIC or os.environ.get("GITHUB_REF") != "refs/heads/" + PUBLIC_BRANCH:
        raise Blocked("unexpected receiver repository or branch")
    token = os.environ.pop("PUBLIC_RENDEZVOUS_TOKEN", "")
    if not token:
        raise Blocked("public rendezvous credential unavailable")
    if subprocess.check_output(["uname", "-m"], text=True).strip() != "arm64":
        raise Blocked("receiver is not native Apple Silicon")
    ci.ROOT.mkdir(mode=0o700)
    ci.WORK.mkdir()
    ci.TEMP.mkdir()
    ci.status(prepared=False, executed=False, published=False)
    received = ci.ROOT / "received"
    received.mkdir()
    publisher = ci.WORK / "native-publisher"
    publisher.mkdir()
    run, attempt = int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"])
    receiver = Receiver(received, run, attempt)
    server = RelayServer(receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    log = ci.ROOT / "tunnel.log"
    process = None
    ready = False
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    installer = pool.submit(acquire_installer, publisher / "publisher-beta21e.exe")
    try:
        with log.open("wb") as out:
            process = subprocess.Popen(["cloudflared", "tunnel", "--url",
                f"http://127.0.0.1:{server.server_port}", "--protocol", "http2"],
                stdout=out, stderr=subprocess.STDOUT,
                env={k: v for k, v in os.environ.items()
                     if k not in ("PUBLIC_RENDEZVOUS_TOKEN", "GITHUB_TOKEN", "GH_TOKEN")})
        url = tunnel_url(process, log)
        meta = {"version": 1, "state": "ready", "run": run, "attempt": attempt,
                "sha": os.environ["GITHUB_SHA"], "branch": PUBLIC_BRANCH,
                "expires": int(time.time()) + 1200, "url": url,
                "key": b64(pub_bytes(receiver.private)), "session": receiver.session,
                "audience": receiver.audience}
        publish_rendezvous(token, meta)
        ready = True
        say("public Mac receiver ready; only public rendezvous metadata published")
        if not receiver.uploaded.wait(1200):
            raise Blocked("Windows transfer did not complete before deadline")
        receiver.phase = "executing"
        try:
            public_src = Path(os.environ["GITHUB_WORKSPACE"]) / "mxbikes-ios"
            shutil.copytree(public_src, ci.WORK / "arm64-lab/mxbikes-ios",
                            ignore=shutil.ignore_patterns("generated-ios-aot", ".git", "__pycache__"))
            extract_zip(received / "harness.zip", ci.WORK / "private-harness",
                        32 * 1024**2, SPARSE)
            for slot, target in (
                ("aot", "arm64-lab/mxbikes-ios/generated-ios-aot"),
                ("state", "native-slice"), ("compat", "native-compat")
            ):
                extract_zip(received / (slot + ".zip"), ci.WORK / target, 6 * 1024**3)
            installer.result(timeout=600)
            ci.status(prepared=True, private_pin=PIN, transfer_verified=True)
            say("all encrypted private inputs verified; starting native build")
            ci.execute()
            receiver.exit_code = 0
        except Exception:
            ci.status(relay_stage="native_or_prepare_failed")
            say("native preparation or execution failed; private details returned")
        # Even failed native builds return their real diagnostic log.
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name, raw in ci.result_files().items():
                z.writestr(name, raw)
        result = out.getvalue()
        if len(result) > MAX_RESULTS:
            raise Blocked("encrypted result bundle exceeds budget")
        receiver.result = result
        receiver.phase = "result"
        if not receiver.delivered.wait(300):
            raise Blocked("Windows did not acknowledge private result storage")
        say("private results acknowledged; transfer closed")
        return receiver.exit_code
    finally:
        if ready:
            try:
                publish_rendezvous(token, {"version": 1, "state": "closed", "run": run,
                                           "attempt": attempt})
            except Exception:
                say("rendezvous close marker failed; endpoint is still terminated")
        if process:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        server.shutdown()
        server.server_close()
        pool.shutdown(wait=False, cancel_futures=True)

class Sender:
    def __init__(self, meta):
        self.meta = meta
        self.session = meta["session"]
        self.private = x25519.X25519PrivateKey.generate()
        self.key = derive(self.private, unb64(meta["key"]), self.session)
    def post(self, path, payload=b"", *, start=False, limit=65536):
        body = seal(self.key, self.session, path, "request", payload)
        if start:
            body = pub_bytes(self.private) + body
        for attempt in range(6):
            try:
                req = urllib.request.Request(self.meta["url"] + path, data=body,
                    method="POST", headers={"Content-Type": "application/octet-stream",
                    "Cache-Control": "no-store", "User-Agent": "NyerahWorks-native-relay"})
                with urllib.request.build_opener(NoRedirect()).open(req, timeout=150) as r:
                    response = r.read(limit + 29)
                if len(response) > limit + 28:
                    raise Blocked("encrypted response too large")
                return unseal(self.key, self.session, path, "response", response)
            except urllib.error.HTTPError as e:
                if e.code not in (429, 502, 503, 504, 520, 522, 524):
                    raise Blocked("encrypted receiver refused request (HTTP %d)" % e.code)
            except (urllib.error.URLError, TimeoutError, OSError):
                pass
            time.sleep(min(2**attempt, 12))
        raise Blocked("encrypted transport retries exhausted")
    def control(self, path, payload=b"", *, start=False):
        return json.loads(self.post(path, payload, start=start))

def publish_results(token, encrypted_result, run, attempt):
    # Bytes are already authenticated and decrypted locally on the PC.
    if len(encrypted_result) > MAX_RESULTS:
        raise Blocked("invalid result size")
    if github(VAULT, token=token).get("private") is not True:
        raise Blocked("result destination is not private")
    files = {}
    total = 0
    with zipfile.ZipFile(io.BytesIO(encrypted_result)) as z:
        for info in z.infolist():
            name = info.filename
            if ("/" in name or "\\" in name or name in files or info.is_dir() or
                stat.S_ISLNK(info.external_attr >> 16) or not (
                    name in ALLOWED_RESULT_NAMES or re.fullmatch(r"[A-Za-z0-9_.-]+\.png", name)
                )):
                raise Blocked("unexpected private result name")
            total += info.file_size
            if total > MAX_RESULTS:
                raise Blocked("result extraction budget exceeded")
            files[name] = z.read(info)
    if "status.json" not in files:
        raise Blocked("private result status missing")
    ref = github(VAULT, "git/ref/heads/" + RESULT_BRANCH, token=token, missing=True)
    parent = ref["object"]["sha"] if ref else None
    tree = []
    for name, raw in files.items():
        blob = github(VAULT, "git/blobs", token=token, method="POST",
                      data={"content": b64(raw), "encoding": "base64"})
        tree.append({"path": f"runs/{run}-{attempt}/{name}", "mode": "100644",
                     "type": "blob", "sha": blob["sha"]})
    body = {"tree": tree}
    if parent:
        body["base_tree"] = github(VAULT, "git/commits/" + parent, token=token)["tree"]["sha"]
    new_tree = github(VAULT, "git/trees", token=token, method="POST", data=body)["sha"]
    commit = github(VAULT, "git/commits", token=token, method="POST", data={
        "message": f"[skip ci] Public Mac validation {run}-{attempt}",
        "tree": new_tree, "parents": [parent] if parent else []})["sha"]
    if parent:
        github(VAULT, "git/refs/heads/" + RESULT_BRANCH, token=token,
               method="PATCH", data={"sha": commit, "force": False})
    else:
        github(VAULT, "git/refs", token=token, method="POST",
               data={"ref": "refs/heads/" + RESULT_BRANCH, "sha": commit})
    say("authenticated native result committed privately; no public game artifacts")

def send():
    if os.environ.get("GITHUB_REPOSITORY") != VAULT or os.environ.get("GITHUB_REF") != "refs/heads/" + SENDER_BRANCH:
        raise Blocked("unexpected private sender repository or branch")
    token = os.environ.get("PRIVATE_INPUT_TOKEN", "")
    expected_sha = os.environ["EXPECTED_PUBLIC_SHA"]
    if not token or not re.fullmatch(r"[0-9a-f]{40}", expected_sha):
        raise Blocked("private token or reviewed public commit unavailable")
    with tempfile.TemporaryDirectory(prefix="mxb-local-transfer-", dir=os.environ["RUNNER_TEMP"]) as temp:
        root = Path(temp)
        # Stage inputs while the Mac installs its transient tunnel dependency.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            staged = pool.submit(stage_sender, root, token)
            meta = discover(expected_sha)
            files = staged.result(timeout=900)
        manifest = {slot: {"size": path.stat().st_size, "sha256": hash_file(path)}
                    for slot, path in files.items()}
        sender = Sender(meta)
        identity = oidc_token(meta["audience"])
        response = sender.control("/start", raw_json({"identity": identity, "manifest": manifest}), start=True)
        if response.get("ok") is not True:
            raise Blocked("encrypted sender handshake not acknowledged")
        say("ephemeral encrypted session established; no repository token transferred")
        for slot, path in files.items():
            with path.open("rb") as f:
                offset = 0
                while True:
                    data = f.read(CHUNK)
                    if not data:
                        break
                    response = sender.control(f"/chunk/{slot}/{offset}", data)
                    offset += len(data)
                    if response.get("offset") != offset:
                        raise Blocked("encrypted chunk acknowledgement mismatch")
                say("encrypted input sent slot=" + slot + " bytes=" + str(offset))
        if sender.control("/finish").get("ok") is not True:
            raise Blocked("encrypted manifest completion not acknowledged")
        deadline = time.monotonic() + 1500
        last = None
        while time.monotonic() < deadline:
            s = sender.control("/status")
            phase = s.get("phase")
            if phase != last:
                say("public native phase=" + str(phase))
                last = phase
            if phase == "result":
                bundle = sender.post("/result", limit=MAX_RESULTS)
                publish_results(token, bundle, int(meta["run"]), int(meta["attempt"]))
                if sender.control("/ack").get("ok") is not True:
                    raise Blocked("result delivery not acknowledged")
                return int(s.get("exit", 1))
            time.sleep(5)
        raise Blocked("public native execution exceeded relay deadline")

if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in ("receive", "send"):
            raise Blocked("explicit sender or receiver mode required")
        sys.exit(receive() if sys.argv[1] == "receive" else send())
    except Blocked as e:
        say("blocked: " + str(e))
        sys.exit(1)
    except Exception:
        say("failed: unexpected transport error; private details suppressed")
        sys.exit(1)
