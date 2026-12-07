#!/usr/bin/env python3
"""Use only the three released, native iOS Mesa frameworks, never the
Playport executable, PE DLLs, JIT extension, store clients or game files."""
import hashlib
import pathlib
import plistlib
import sys
import zipfile

EXPECTED = "2620958cb60a0b452351976ec5d43fd179d1a2ada9d1cc4adef5b7b89beca04a"
NAMES = ("KosmicKrisp", "MesaGallium", "MesaEGL")
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def main():
    archive, target = map(pathlib.Path, sys.argv[1:])
    if digest(archive) != EXPECTED:
        raise ValueError("Official release archive SHA256 mismatch")
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        for name in NAMES:
            # Only exact, flat framework binaries and their Info.plists.
            suffix = f"/Frameworks/{name}.framework/{name}"
            candidates = [n for n in z.namelist() if n.startswith("Payload/") and n.endswith(suffix) and n.count("/") == 4]
            if len(candidates) != 1:
                raise ValueError(f"Missing or ambiguous framework: {name}: {candidates}")
            entry = candidates[0]
            info = entry.rsplit("/", 1)[0] + "/Info.plist"
            if z.namelist().count(info) != 1:
                raise ValueError("Missing framework metadata")
            p = plistlib.loads(z.read(info))
            if p["CFBundleExecutable"] != name or p["CFBundlePackageType"] != "FMWK":
                raise ValueError("Unexpected framework bundle identity")
            dst = target / f"{name}.framework"
            dst.mkdir()
            binary = z.read(entry)
            if not 1024 <= len(binary) <= 128 * 1024**2:
                raise ValueError("Framework size out of bounds")
            (dst / name).write_bytes(binary)
            (dst / name).chmod(0o755)
            (dst / "Info.plist").write_bytes(z.read(info))
            print(f"NATIVE_GL_FRAMEWORK {name} bytes={len(binary)} sha256={digest(dst / name)}")
    if set(p.name for p in target.iterdir()) != {n + ".framework" for n in NAMES}:
        raise ValueError("Unexpected extracted files")

if __name__ == "__main__":
    main()
