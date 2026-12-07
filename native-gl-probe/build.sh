#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "$(uname -m)" in
  arm64|x86_64) echo "NATIVE_GL_BUILD_HOST $(uname -m)" ;;
  *) echo "Unsupported macOS build host" >&2; exit 1 ;;
esac
# The iPhoneOS compiler target below remains arm64 on either host.
# Select a real iPhoneOS 26+ SDK on this runner; no external SDK extraction.
selected=""
for x in /Applications/Xcode*.app; do
  [[ -d "$x/Contents/Developer" ]] || continue
  version=$(DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || true)
  [[ "$version" =~ ^[0-9]+(\.[0-9]+)*$ ]] || continue
  if (( ${version%%.*} >= 26 )); then selected="$x/Contents/Developer"; break; fi
done
if [[ -n "$selected" ]]; then export DEVELOPER_DIR="$selected"; fi
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
version=$(xcrun --sdk iphoneos --show-sdk-version)
echo "NATIVE_GL_SDK $version $sdk"
(( ${version%%.*} >= 26 ))
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/native-gl.XXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/NativeGL.app"
mkdir -p "$app"
curl --fail --location --retry 3 --silent --show-error \
  https://github.com/playportdev/playport/releases/download/v0.5.0/Playport-0.5.0.ipa \
  -o "$work/upstream.ipa"
python3 extract_frameworks.py "$work/upstream.ipa" "$app/Frameworks"
for name in MesaEGL MesaGallium KosmicKrisp; do
  binary="$app/Frameworks/$name.framework/$name"
  arch=$(xcrun lipo -archs "$binary")
  [[ "$arch" == arm64 ]]
  xcrun vtool -show-build "$binary" | tee "$work/$name.build"
  grep -Eq 'platform IOS($|[[:space:]])' "$work/$name.build"
  xcrun otool -L "$binary" | tee "$work/$name.deps"
  # No references to the Playport executable, Wine, FEX, JIT helpers,
  # other bundled frameworks, or non-system dependencies are permitted.
  python3 - "$work/$name.deps" <<'PY'
import sys
for line in open(sys.argv[1]).read().splitlines()[1:]:
    dep=line.strip().split(" (",1)[0]
    if dep.startswith(("/System/Library/","/usr/lib/")):continue
    if dep in {"@rpath/"+n+".framework/"+n for n in ("MesaEGL","MesaGallium","KosmicKrisp")}:continue
    raise SystemExit("Unexpected framework dependency: "+dep)
PY
done
xcrun --sdk iphoneos clang -target arm64-apple-ios26.0 -isysroot "$sdk" \
  -O2 -Wall -Wextra -Werror -c native_gl_bridge.c -o "$work/bridge.o"
xcrun --sdk iphoneos clang -target arm64-apple-ios26.0 -isysroot "$sdk" \
  -fobjc-arc -O2 -Wall -Wextra -Wno-deprecated-declarations \
  probe.m "$work/bridge.o" -F "$app/Frameworks" \
  -framework MesaEGL -framework MesaGallium -framework KosmicKrisp \
  -framework UIKit -framework Foundation -framework Metal -framework QuartzCore -framework CoreGraphics \
  -Wl,-rpath,@executable_path/Frameworks -o "$app/NativeGL"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.nyerahworks.nativeglprobe</string>
<key>CFBundleName</key><string>NativeGL</string>
<key>CFBundleExecutable</key><string>NativeGL</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>MinimumOSVersion</key><string>26.0</string>
<key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>
<key>UILaunchScreen</key><dict/>
<key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
</dict></plist>
PLIST
plutil -lint "$app/Info.plist"
for name in MesaEGL MesaGallium KosmicKrisp; do
  codesign --force --sign - "$app/Frameworks/$name.framework"
done
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
xcrun otool -L "$app/NativeGL"
xcrun vtool -show-build "$app/NativeGL"
# This is a build/link/sign gate, not a device execution result. The app
# has no JIT helper or entitlement request. Library internals still need
# actual ordinary-distribution-signed device testing; nm is informational.
for name in MesaEGL MesaGallium KosmicKrisp; do
  echo "NATIVE_GL_MEMORY_IMPORTS $name"
  xcrun nm -u "$app/Frameworks/$name.framework/$name" | grep -E '(_mmap|_mprotect|_vm_protect|_mach_vm_protect|_pthread_jit_write_protect|_sys_icache_invalidate)$' || true
done
echo "NATIVE_GL_BUILD_PASS frameworks=3 ios_arm64=true synthetic_app_linked=true jit_helper_included=false device_execution_verified=false gpu_pixels_verified=false"
# No publication of the upstream binaries or the app. Only CI evidence.
