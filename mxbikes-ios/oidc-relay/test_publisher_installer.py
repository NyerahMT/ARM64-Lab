import hashlib
import io
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from publisher_installer import InstallerError, archive_link, stream_verified, ARCHIVE_PAGE

class Response(io.BytesIO):
    def __init__(self, data, kind="application/x-msdos-program", length=None):
        super().__init__(data)
        self.headers = Message()
        self.headers["Content-Type"] = kind
        if length is not None:
            self.headers["Content-Length"] = str(length)

class InstallerTests(unittest.TestCase):
    def test_public_link(self):
        html = b'<a href="/files/mxbikes-beta21e.exe">Download now</a>'
        self.assertEqual(archive_link(html, ARCHIVE_PAGE), ARCHIVE_PAGE)

    def test_reject_alternate_host(self):
        with self.assertRaises(InstallerError):
            archive_link(b'<a href="https://example.com/a.exe">Download now</a>',ARCHIVE_PAGE)

    def test_reject_wrong_file(self):
        with self.assertRaises(InstallerError):
            archive_link(b'<a href="/files/mxbikes-beta21g.exe">Download now</a>',ARCHIVE_PAGE)

    def test_verified_binary(self):
        data=b"MZ"+b"test"*100
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"file.exe"
            self.assertEqual(stream_verified(Response(data,length=len(data)),target,
                        expected_size=len(data),expected_sha=hashlib.sha256(data).hexdigest()),len(data))
            self.assertEqual(target.read_bytes(),data)

    def test_fail_closed_and_cleanup(self):
        data=b"MZ"+b"test"*100
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"file.exe"
            cases=[(Response(b"<html>","text/html"),len(data),hashlib.sha256(data).hexdigest()),
                   (Response(data,length=3),len(data),hashlib.sha256(data).hexdigest()),
                   (Response(data),len(data),"0"*64),
                   (Response(b"XX"+data[2:]),len(data),hashlib.sha256(data).hexdigest()),
                   (Response(data[:-1]),len(data),hashlib.sha256(data).hexdigest())]
            for r,n,h in cases:
                with self.subTest(r=r),self.assertRaises(InstallerError):
                    stream_verified(r,target,expected_size=n,expected_sha=h)
                self.assertFalse(target.exists())

if __name__ == "__main__":
    unittest.main()
