"""Acquire the publicly downloadable, pinned beta21e installer.

Follow the archive's ordinary download page, including its countdown and
session cookie. Never skip the integrity check or obtain license credentials.
"""
import hashlib
import http.cookiejar
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

INSTALLER_SIZE = 2379994783
INSTALLER_SHA = "a4c688dab24ab5499171d1416649b109a39b8cd6e82892055db382ea852c0ab0"
ARCHIVE_PAGE = "https://betas.mxb-mods.com/files/mxbikes-beta21e.exe"
PUBLISHER_URL = "https://www.mx-bikes.com/downloads/mxbikes-beta21e.exe"
USER_AGENT = "MXB-native-validation"
PAGE_LIMIT = 65536
DEADLINE_SECONDS = 720

class InstallerError(RuntimeError):
    pass

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise InstallerError("insecure_redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

class DownloadLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current = None
    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current = [dict(attrs).get("href", ""), ""]
    def handle_data(self, data):
        if self.current is not None:
            self.current[1] += data
    def handle_endtag(self, tag):
        if tag == "a" and self.current is not None:
            self.links.append(self.current)
            self.current = None

def archive_link(page, origin):
    if len(page) > PAGE_LIMIT:
        raise InstallerError("archive_page_too_large")
    parser = DownloadLinks()
    parser.feed(page.decode("utf-8", errors="replace"))
    matches = [urllib.parse.urljoin(origin, href) for href, label in parser.links
               if href and "download now" in label.lower()]
    if len(matches) != 1:
        raise InstallerError("archive_link_missing_or_ambiguous")
    parsed = urllib.parse.urlsplit(matches[0])
    if (parsed.scheme != "https" or parsed.hostname != "betas.mxb-mods.com"
            or parsed.username or parsed.password
            or parsed.port not in (None, 443)
            or parsed.path != "/files/mxbikes-beta21e.exe"):
        raise InstallerError("archive_link_not_expected_public_file")
    return matches[0]

def request(url, referer=None):
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if referer:
        headers["Referer"] = referer
    return urllib.request.Request(url, headers=headers)

def opener():
    return urllib.request.build_opener(HTTPSOnly(),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def response_type(response):
    return response.headers.get_content_type().lower()

def open_archive(session):
    r = session.open(request(ARCHIVE_PAGE), timeout=40)
    if response_type(r) != "text/html":
        return r
    with r:
        page = r.read(PAGE_LIMIT+1)
        origin = r.url
        link = archive_link(page, origin)
    # Follow the actual public download link only after the displayed wait.
    time.sleep(12)
    return session.open(request(link, origin), timeout=90)

def describe(exc):
    if isinstance(exc, urllib.error.HTTPError):
        return "http_" + str(exc.code)
    if isinstance(exc, urllib.error.URLError):
        return "url_" + describe(exc.reason)
    if isinstance(exc, socket.gaierror):
        return "dns_" + str(exc.errno)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls_certificate"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, InstallerError):
        return str(exc)
    if isinstance(exc, OSError):
        return type(exc).__name__ + "_" + str(exc.errno)
    return type(exc).__name__

def stream_verified(response, dest, *, expected_size=INSTALLER_SIZE,
                    expected_sha=INSTALLER_SHA, deadline=None):
    """Verify exact size, PE header and SHA-256 before publishing the file."""
    deadline = deadline or time.monotonic()+DEADLINE_SECONDS
    if response_type(response) in ("text/html", "text/plain", "application/json"):
        raise InstallerError("nonbinary_response")
    length = response.headers.get("Content-Length")
    if length is not None:
        try:
            actual_length = int(length)
        except ValueError:
            raise InstallerError("invalid_content_length") from None
        if actual_length != expected_size:
            raise InstallerError("content_length_mismatch")
    size = 0
    sha = hashlib.sha256()
    try:
        with dest.open("xb") as f:
            while True:
                if time.monotonic() >= deadline:
                    raise InstallerError("transfer_deadline")
                chunk = response.read(1024*1024)
                if not chunk:
                    break
                if size == 0 and not chunk.startswith(b"MZ"):
                    raise InstallerError("invalid_executable_header")
                size += len(chunk)
                if size > expected_size:
                    raise InstallerError("file_too_large")
                sha.update(chunk)
                f.write(chunk)
        if size != expected_size:
            raise InstallerError("file_size_mismatch")
        if sha.hexdigest() != expected_sha:
            raise InstallerError("sha256_mismatch")
        return size
    except BaseException:
        dest.unlink(missing_ok=True)
        raise

def acquire(dest, *, report=None):
    dest = Path(dest)
    if dest.exists() or dest.is_symlink():
        raise InstallerError("destination_exists")
    failures = []
    deadline = time.monotonic()+DEADLINE_SECONDS
    for source in ("archive", "publisher"):
        if time.monotonic() >= deadline:
            break
        try:
            session = opener()
            response = (open_archive(session) if source == "archive"
                        else session.open(request(PUBLISHER_URL), timeout=40))
            with response:
                size = stream_verified(response,dest,deadline=deadline)
            if report:
                report(source + ":verified")
            return {"source":source, "bytes":size, "sha256":INSTALLER_SHA}
        except Exception as exc:
            dest.unlink(missing_ok=True)
            reason = source + ":" + describe(exc)
            failures.append(reason)
            if report:
                report(reason)
    raise InstallerError("publisher_installer_unavailable:" + ",".join(failures))

if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) != 2:
        raise SystemExit("usage: publisher_installer.py destination")
    started = time.monotonic()
    try:
        result = acquire(Path(sys.argv[1]), report=lambda s: print("INSTALLER_ATTEMPT "+s,flush=True))
        result["seconds"] = round(time.monotonic()-started,2)
        print("INSTALLER_VERIFIED "+json.dumps(result),flush=True)
    except InstallerError as e:
        print("INSTALLER_FAILED "+str(e),flush=True)
        raise SystemExit(1)
