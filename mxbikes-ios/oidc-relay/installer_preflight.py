"""Bounded diagnostics of public publisher endpoints on native macOS.

No private inputs, credentials, tailnet membership, package upload, or installer
execution. Limit each request to a 64 KiB sample and a 20-second timeout.
"""
import concurrent.futures
from html.parser import HTMLParser
import http.cookiejar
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

class PublicLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.active = None
    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.active = [dict(attrs).get("href", ""), ""]
    def handle_data(self, data):
        if self.active is not None:
            self.active[1] += data
    def handle_endtag(self, tag):
        if tag == "a" and self.active is not None:
            self.links.append(self.active)
            self.active = None

def archive_download_link():
    url = URLS[1]
    opener = urllib.request.build_opener(HTTPSOnly(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    try:
        with opener.open(urllib.request.Request(url,headers={"User-Agent":"MXB-native-validation"}),timeout=20) as response:
            page = response.read(65536)
            origin = response.url
        parser = PublicLinks()
        parser.feed(page.decode("utf-8",errors="replace"))
        matches = [urllib.parse.urljoin(origin,href) for href,label in parser.links
                   if "download now" in label.lower() and href]
        if len(matches) != 1:
            print("ARCHIVE_PUBLIC_LINK missing_or_ambiguous",flush=True)
            return
        link = matches[0]
        parsed = urllib.parse.urlsplit(link)
        # Only the archive's advertised HTTPS download link is followed.
        if parsed.scheme != "https" or parsed.hostname != "betas.mxb-mods.com":
            print("ARCHIVE_PUBLIC_LINK alternate_host=" + str(parsed.hostname),flush=True)
            return
        print("ARCHIVE_PUBLIC_LINK path=" + parsed.path + " query_keys=" + str(sorted(dict(urllib.parse.parse_qsl(parsed.query)).keys())),flush=True)
        # Respect the site's displayed download countdown.
        time.sleep(12)
        req=urllib.request.Request(link,headers={"User-Agent":"MXB-native-validation","Referer":origin,
                                                  "Range":"bytes=0-65535","Accept-Encoding":"identity"})
        with opener.open(req,timeout=20) as r:
            sample=r.read(65536)
            print("ARCHIVE_PUBLIC_SAMPLE " + json.dumps({"status":r.status,"host":urllib.parse.urlsplit(r.url).hostname,
                    "content_type":r.headers.get("Content-Type"),"content_length":r.headers.get("Content-Length"),
                    "content_range":r.headers.get("Content-Range"),"sample_bytes":len(sample),"mz_header":sample.startswith(b"MZ")}),flush=True)
    except Exception as e:
        print("ARCHIVE_PUBLIC_LINK_ERROR " + type(e).__name__ + " " + str(getattr(e,"code","")),flush=True)

if __name__ == "__main__":
    import platform
    assert platform.machine() == "arm64" and platform.system() == "Darwin"
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for result in pool.map(probe,URLS):
            print("PUBLISHER_PROBE " + json.dumps(result),flush=True)
    archive_download_link()
