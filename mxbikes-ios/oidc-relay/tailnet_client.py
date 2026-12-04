"""Private tailnet transport for the existing encrypted native relay.

The application-layer OIDC handshake and X25519/AES-GCM chunk protocol
are unchanged. Tailscale replaces only the temporary HTTPS tunnel.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import tempfile
import time
from pathlib import Path
import client as core
from transport import *

PORT = 18765
TAILNET = ipaddress.ip_network("100.64.0.0/10")


def relay_address(value):
    ip = ipaddress.IPv4Address(value)
    if ip not in TAILNET:
        raise core.Blocked("relay is not a Tailscale IPv4 address")
    return str(ip)


class TailnetClient(core.Client):
    def __init__(self):
        self.origin = relay_address(os.environ["RELAY_IP"])
        self.session = os.environ["RELAY_SESSION"]
        if not HEX.fullmatch(self.session):
            raise core.Blocked("invalid relay session")
        self.private = x25519.X25519PrivateKey.generate()
        self.key = derive(self.private, unb64(os.environ["RELAY_KEY"]), self.session)

    def post(self, path, payload=b"", initial=False, limit=65536):
        body = seal(self.key, self.session, path, "request", payload)
        if initial:
            body = pub(self.private) + body
        deadline = time.monotonic() + (90 if initial else 180)
        while time.monotonic() < deadline:
            conn = http.client.HTTPConnection(self.origin, PORT, timeout=30)
            try:
                conn.request("POST", path, body=body, headers={
                    "Content-Type": "application/octet-stream",
                    "Cache-Control": "no-store", "Connection": "close",
                })
                response = conn.getresponse()
                if response.status == 200:
                    data = response.read(limit + 29)
                    if len(data) > limit + 28:
                        raise core.Blocked("encrypted response too large")
                    return open_box(self.key, self.session, path, "response", data)
                if response.status != 403 or not initial:
                    raise core.Blocked("private relay request refused (HTTP %d)" % response.status)
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
            time.sleep(2)
        raise core.Blocked("private relay transfer deadline")


class SyntheticStageError(core.Blocked):
    """A synthetic failure with a static label safe for the public job log."""


def synthetic(client, report_stage):
    # No game assets, installer download, compiler or proprietary runtime.
    report_stage("input_workspace")
    with tempfile.TemporaryDirectory(prefix="mxb-tailnet-proof-") as tmp:
        root = Path(tmp)
        client.fetch(root, report_stage=report_stage)
        report_stage("result_prepare")
        report = {
            "synthetic": True,
            "architecture": platform.machine(),
            "sha256": {slot: digest(root / (slot + ".zip")) for slot in LIMITS},
        }
        payload = raw(report)
        import io
        import zipfile
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("status.json", payload)
        data = archive.getvalue()
        manifest = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        report_stage("result_delivery")
        if not client.control("/result-start", raw(manifest)).get("ok"):
            raise core.Blocked("synthetic result start refused")
        if client.control("/result/0", data).get("offset") != len(data):
            raise core.Blocked("synthetic result acknowledgement mismatch")
        if not client.control("/complete").get("ok"):
            raise core.Blocked("synthetic result completion refused")
        core.say("TAILNET_ENCRYPTED_SYNTHETIC_PASS")
    return 0


def run_synthetic():
    stage = "client_init"

    def report_stage(value):
        nonlocal stage
        stage = value

    try:
        return synthetic(TailnetClient(), report_stage)
    except Exception:
        raise SyntheticStageError(stage) from None


def main():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise core.Blocked("native Apple Silicon required")
    mode = os.environ["RELAY_MODE"]
    if mode == "synthetic":
        return run_synthetic()
    if mode == "native":
        # The previous native client stages the exact pinned runtime directory,
        # avoids the recursive symlink and uses the existing resume harness.
        core.Client = TailnetClient
        return core.main(delivery_only=True)
    raise core.Blocked("unsupported relay mode")


def entrypoint():
    try:
        return main()
    except SyntheticStageError as exc:
        core.say("synthetic relay failed at stage=" + str(exc))
    except Exception:
        core.say("private relay failed before result delivery; private diagnostics withheld")
    return 1


if __name__ == "__main__":
    raise SystemExit(entrypoint())
