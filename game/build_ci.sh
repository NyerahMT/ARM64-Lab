#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
VERSION=4.5.1
BASE="https://github.com/godotengine/godot-builds/releases/download/$VERSION-stable"
TOOLS="$HOME/.selfmade-godot-$VERSION"
TEMPLATES="$HOME/Library/Application Support/Godot/export_templates/$VERSION.stable"
OUT="$RUNNER_TEMP/self-made-output"
mkdir -p "$TOOLS" "$TEMPLATES" "$OUT"
echo "::group::Apple toolchain"
uname -m
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
echo "::endgroup::"
if [ ! -x "$TOOLS/Godot.app/Contents/MacOS/Godot" ]; then
 curl --fail --location --retry 3 "$BASE/Godot_v$VERSION-stable_macos.universal.zip" -o "$RUNNER_TEMP/godot-editor.zip"
 ditto -x -k "$RUNNER_TEMP/godot-editor.zip" "$TOOLS"
 rm "$RUNNER_TEMP/godot-editor.zip"
fi
GODOT="$TOOLS/Godot.app/Contents/MacOS/Godot"
"$GODOT" --version
if [ ! -s "$TEMPLATES/ios.zip" ]; then
 curl --fail --location --retry 3 "$BASE/Godot_v$VERSION-stable_export_templates.tpz" -o "$RUNNER_TEMP/templates.tpz"
 python3 - "$RUNNER_TEMP/templates.tpz" "$TEMPLATES" <<'PY'
import pathlib, zipfile, sys, shutil
dest=pathlib.Path(sys.argv[2])
with zipfile.ZipFile(sys.argv[1]) as z:
    entry=next(n for n in z.namelist() if n.endswith("/ios.zip"))
    with z.open(entry) as f,(dest/"ios.zip").open("wb") as out:shutil.copyfileobj(f,out)
assert (dest/"ios.zip").stat().st_size>1000000
PY
 rm "$RUNNER_TEMP/templates.tpz"
fi
echo "::group::Godot import and scene validation"
"$GODOT" --headless --path "$ROOT" --editor --import --quit 2>&1 | tee "$OUT/import.log"
if grep -E "SCRIPT ERROR|Parse Error|Error importing|Failed loading resource|Can.t import file" "$OUT/import.log"; then exit 1; fi
"$GODOT" --headless --path "$ROOT" --quit-after 300 -- --smoke 2>&1 | tee "$OUT/smoke.log"
grep -F "SELF MADE SMOKE PASS" "$OUT/smoke.log"
grep -F "INTERACTION PASS" "$OUT/smoke.log"
grep -F "AUDIO PASS" "$OUT/smoke.log"
grep -F "NIGHT PROJECT PASS" "$OUT/smoke.log"
grep -F "NIGHT SCENE PASS" "$OUT/smoke.log"
grep -F "CUSTOMER LOOP PASS" "$OUT/smoke.log"
grep -F "CUSTOMER STATION PASS" "$OUT/smoke.log"
grep -F "PLAYER PRESENCE PASS" "$OUT/smoke.log"
if grep -E 'SCRIPT ERROR|Parse Error' "$OUT/import.log" "$OUT/smoke.log"; then exit 1; fi
echo "::endgroup::"
echo "::group::Export native Xcode project"
# Placeholder team ID is only for generating the project. No Apple identity is used.
"$GODOT" --headless --path "$ROOT" --export-release iOS "$OUT/SelfMade.ipa" 2>&1 | tee "$OUT/export.log"
test -d "$OUT/SelfMade.xcodeproj"
xcodebuild -project "$OUT/SelfMade.xcodeproj" -list
echo "::endgroup::"
echo "::group::Compile unsigned iPhoneOS application"
xcodebuild -project "$OUT/SelfMade.xcodeproj" -scheme SelfMade -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' -derivedDataPath "$OUT/DerivedData" CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" DEVELOPMENT_TEAM="" IPHONEOS_DEPLOYMENT_TARGET=16.0 TARGETED_DEVICE_FAMILY="1,2" build 2>&1 | tee "$OUT/xcode.log"
APP="$OUT/DerivedData/Build/Products/Release-iphoneos/SelfMade.app"
test -f "$APP/Info.plist"
EXE="$(/usr/libexec/PlistBuddy -c 'Print CFBundleExecutable' "$APP/Info.plist")"
test -x "$APP/$EXE"
lipo "$APP/$EXE" -verify_arch arm64
lipo -archs "$APP/$EXE"
echo "ARM64 DEVICE EXECUTABLE PASS"
xcrun vtool -show-build "$APP/$EXE" | tee "$OUT/platform.log"
grep -Eq "platform[[:space:]]+IOS([[:space:]]|$)" "$OUT/platform.log"
find "$APP" -name '*.pck' -print | grep .
mkdir -p "$OUT/package/Payload"
ditto "$APP" "$OUT/package/Payload/SelfMade.app"
(cd "$OUT/package" && zip -qry "$OUT/SelfMade-native-unsigned.ipa" Payload)
unzip -tq "$OUT/SelfMade-native-unsigned.ipa"
python3 - "$OUT/SelfMade-native-unsigned.ipa" <<'PY'
import sys, zipfile, plistlib, struct
with zipfile.ZipFile(sys.argv[1]) as z:
    root="Payload/SelfMade.app/"
    info=plistlib.loads(z.read(root+"Info.plist"))
    exe=z.getinfo(root+info["CFBundleExecutable"])
    assert exe.file_size>1000000 and (exe.external_attr >> 16) & 0o111
    assert any(n.startswith(root) and n.endswith(".pck") for n in z.namelist())
    print("IPA PAYLOAD PASS", info["CFBundleIdentifier"], exe.file_size, "bytes")
PY
shasum -a 256 "$OUT/SelfMade-native-unsigned.ipa" | tee "$OUT/SHA256.txt"
echo "NATIVE IPA PASS"
echo "::endgroup::"
