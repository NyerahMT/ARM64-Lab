"""Bounded diagnostics of public publisher endpoints on native macOS.

No private inputs, credentials, tailnet membership, package upload, or installer
execution. Limit each request to a 64 KiB sample and a 20-second timeout.
"""
import concurrent.futures
import json
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

URLS = (
    "https://www.mx-bikes.com/downloads/mxbikes-beta21e.exe",
    "https://betas.mxb-mods.com/files/mxbikes-beta21e.exe",
)
SIZE = 2379994783

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise ValueError("non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def probe(url):
    host = urllib.parse.urlsplit(url).hostname
    result = {"url": url}
    try:
        result["dns_count"] = len({x[4][0] for x in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
    except OSError as e:
        result["dns_error"] = repr(e)
    for method in ("HEAD", "GET"):
        started = time.monotonic()
        req = urllib.request.Request(url, method=method, headers={
            "Range": "bytes=0-65535", "User-Agent": "MXB-native-validation",
            "Accept-Encoding": "identity",
        })
        info = {}
        try:
            with urllib.request.build_opener(HTTPSOnly()).open(req, timeout=20) as r:
                info.update(status=r.status, final_url=r.url,
                            content_length=r.headers.get("Content-Length"),
                            content_range=r.headers.get("Content-Range"),
                            content_type=r.headers.get("Content-Type"))
                if method == "GET":
                    sample = r.read(65536)
                    info["sample_bytes"] = len(sample)
                    info["mz_header"] = sample.startswith(b"MZ")
        except Exception as e:
            info["error"] = repr(e)
        info["seconds"] = round(time.monotonic()-started, 3)
        result[method] = info
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp)/"sample"
        # --max-filesize and --range bound both supporting and non-supporting servers.
        p = subprocess.run(["curl","--location","--proto","=https","--proto-redir","=https",
                            "--silent","--show-error","--max-time","20","--connect-timeout","10",
                            "--range","0-65535","--max-filesize","65536",
                            "--output",str(output),"--write-out",
                            "%{http_code} %{size_download} %{time_total} %{url_effective}",url],
                           capture_output=True, text=True)
        result["curl"] = {"exit":p.returncode, "summary":p.stdout.strip(), "error":p.stderr.strip()}
        if output.is_file():
            result["curl"]["mz_header"] = output.read_bytes()[:2] == b"MZ"
    return result

if __name__ == "__main__":
    import platform
    assert platform.machine() == "arm64" and platform.system() == "Darwin"
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for result in pool.map(probe,URLS):
            print("PUBLISHER_PROBE " + json.dumps(result),flush=True)
