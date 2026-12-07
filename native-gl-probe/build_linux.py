#!/usr/bin/env python3
"""SDK-independent build/link check, not an Apple SDK or device test.
No redistribution of upstream binaries. Use the exact released frameworks."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

from extract_frameworks import main as extract_main

ROOT = Path(__file__).resolve().parent
WORK = Path(sys.argv[1]).resolve()
WORK.mkdir(parents=True, exist_ok=False)
FW = WORK / "Frameworks"
BIN = WORK / "NativeGL"
NAMES = ("MesaEGL", "MesaGallium", "KosmicKrisp")

def run(*args):
    args = [str(a) for a in args]
    print("RUN", subprocess.list2cmdline(args), flush=True)
    subprocess.run(args, check=True)

def macho(path):
    data = path.read_bytes()
    magic, cpu, sub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<8I", data)
    assert magic == 0xfeedfacf and cpu == 0x0100000c, (path, hex(magic), hex(cpu))
    assert 32 + sizeofcmds <= len(data), path
    result = {"filetype": filetype, "flags": flags, "platform": [], "loads": [], "rpaths": [], "entry": False}
    offset = 32
    for i in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, offset)
        assert size >= 8 and offset + size <= 32 + sizeofcmds
        if cmd == 0x32:
            result["platform"].append(struct.unpack_from("<III", data, offset + 8))
        if cmd in (0xc, 0x80000018, 0x8000001f, 0x80000023, 0x20, 0xd, 0x8000001c):
            idx = struct.unpack_from("<I", data, offset + 8)[0]
            assert 8 <= idx < size
            name = data[offset+idx:offset+size].split(b"\0", 1)[0].decode()
            if cmd == 0x8000001c: result["rpaths"].append(name)
            elif cmd != 0xd: result["loads"].append(name)
        if cmd == 0x80000028: result["entry"] = True
        offset += size
    assert offset == 32 + sizeofcmds
    assert len(result["platform"]) == 1 and result["platform"][0][0] == 2, (path, result)
    return result

archive = WORK / "upstream.ipa"
run("curl", "--fail", "--location", "--retry", "3", "--silent", "--show-error",
    "https://github.com/playportdev/playport/releases/download/v0.5.0/Playport-0.5.0.ipa", "-o", archive)
run(sys.executable, ROOT/"extract_frameworks.py", archive, FW)
allowed = {"@rpath/"+n+".framework/"+n for n in NAMES}
frameworks = [FW/(n+".framework")/n for n in NAMES]
for f in frameworks:
    info = macho(f)
    assert info["filetype"] == 6, (f, info)
    assert all(x in allowed or x.startswith(("/System/Library/","/usr/lib/")) for x in info["loads"]), info
    print("LINUX_FRAMEWORK_PASS", f.name, info, flush=True)

# Reuse the exact fixture logic from the SDK build; do not fork the GL tests.
source = (ROOT/"probe.m").read_text()
start = source.index("typedef unsigned G;")
end = source.index("@interface MetalSurface")
assert start < end and "static int tests(void)" in source[start:end]
(WORK/"probe_tests.inc").write_text(source[start:end])
bridge = (ROOT/"native_gl_bridge.c").read_text()
bridge = re.sub(r"(?m)^#include <(?:stdio|stdlib|string)\.h>\s*$", "", bridge)
(WORK/"native_gl_bridge.c").write_text('#include "freestanding.h"\n'+bridge)
# Explicit, narrow public ABI declarations, not fabricated complete SDK stubs.
libs = {
    "libSystem": ("/usr/lib/libSystem.B.dylib", "dyld_stub_binder _printf _snprintf _setenv _abs _strstr _memcpy _memset"),
    "libobjc": ("/usr/lib/libobjc.A.dylib", "_objc_getClass _objc_getProtocol _sel_registerName _objc_allocateClassPair _objc_registerClassPair _class_addMethod _class_addProtocol _objc_msgSend _objc_autoreleasePoolPush _objc_autoreleasePoolPop _object_getClass _OBJC_CLASS_$_NSObject"),
    "UIKit": ("/System/Library/Frameworks/UIKit.framework/UIKit", "_UIApplicationMain"),
    "Foundation": ("/System/Library/Frameworks/Foundation.framework/Foundation", "_OBJC_CLASS_$_NSString"),
    "Metal": ("/System/Library/Frameworks/Metal.framework/Metal", "_MTLCreateSystemDefaultDevice"),
    "QuartzCore": ("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", "_OBJC_CLASS_$_CAMetalLayer"),
}
stubs = []
for name,(install,symbols) in libs.items():
    f=WORK/(name+".tbd")
    f.write_text("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-ios ]\ninstall-name: "+install+
        "\nexports:\n  - targets: [ arm64-ios ]\n    symbols: [ "+", ".join(symbols.split())+" ]\n...\n")
    stubs.append(f)
objects = []
for src in (WORK/"native_gl_bridge.c", ROOT/"probe_freestanding.c"):
    obj = WORK/(src.stem+".o")
    run(sys.executable,"-m","ziglang","cc","-target","aarch64-ios.26.0","-std=gnu11","-O2","-ffreestanding","-fno-stack-protector","-Wall","-Wextra","-Werror","-I",ROOT,"-I",WORK,"-c",src,"-o",obj)
    objects.append(obj)
lld = os.environ.get("LD64_LLD") or shutil.which("ld64.lld")
if not lld:
    options = sorted(Path("/usr/lib").glob("llvm-*/bin/ld64.lld"), reverse=True)
    if not options: raise SystemExit("ld64.lld unavailable")
    lld = str(options[0])
run(lld,"-arch","arm64","-platform_version","ios","26.0","26.0","-e","_main","-pie","-headerpad","0x1000","-rpath","@executable_path/Frameworks","-o",BIN,*objects,*stubs,*frameworks)
info = macho(BIN)
assert info["filetype"] == 2 and info["flags"] & 0x200000 and info["entry"], info
assert "@executable_path/Frameworks" in info["rpaths"], info
assert allowed.issubset(info["loads"]), info
assert all(x in allowed or x.startswith(("/System/Library/","/usr/lib/")) for x in info["loads"]), info
print("NATIVE_GL_LINUX_LINK_PASS",info,"bytes",BIN.stat().st_size,"sha256",hashlib.sha256(BIN.read_bytes()).hexdigest(),flush=True)
print("NATIVE_GL_RESULT framework_count=3 target=ios-arm64 sdk_used=false device_execution_verified=false gpu_pixels_verified=false ipa_generated=false",flush=True)
