#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT_DIR/cmd/may/systemauth/OneNodSystemAuth.swift"
OUT_APP="${ONENOD_SYSTEM_AUTH_APP:-$HOME/.onenod/system-auth/OneNodSystemAuth.app}"
SIGN_ID=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sign-identity) SIGN_ID="$2"; shift 2 ;;
    --out) OUT_APP="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$SIGN_ID" ]]; then
  if security find-identity -v -p codesigning 2>/dev/null | grep -Fq '"OneNod Local Code Signing"'; then
    SIGN_ID="OneNod Local Code Signing"
  else
    SIGN_ID="-"
  fi
fi

mkdir -p "$(dirname "$OUT_APP")"
rm -rf "$OUT_APP"
mkdir -p "$OUT_APP/Contents/MacOS"

cat > "$OUT_APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>OneNodSystemAuth</string>
  <key>CFBundleIdentifier</key>
  <string>dev.onenod.system-auth</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>OneNodSystemAuth</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
PLIST

swiftc -O \
  -framework AppKit \
  -framework ApplicationServices \
  -framework CoreGraphics \
  -framework CryptoKit \
  -framework IOKit \
  -framework Security \
  "$SRC" -o "$OUT_APP/Contents/MacOS/OneNodSystemAuth"

if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --sign "-" --identifier "dev.onenod.system-auth" "$OUT_APP"
else
  codesign --force --sign "$SIGN_ID" --identifier "dev.onenod.system-auth" \
    --requirements "=designated => identifier \"dev.onenod.system-auth\" and certificate leaf[subject.CN] = \"$SIGN_ID\"" \
    "$OUT_APP"
fi

codesign --verify --deep --strict "$OUT_APP"
echo "Built and signed: $OUT_APP (identity: $SIGN_ID)"
