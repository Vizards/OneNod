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

# Guard against accidentally wiping a plain directory when --out is misused.
OUT_APP="${OUT_APP%/}"
if [[ "$OUT_APP" != *.app ]]; then
  echo "Refusing --out path that does not end with .app: $OUT_APP" >&2
  exit 2
fi
if [[ -e "$OUT_APP" && ! -f "$OUT_APP/Contents/Info.plist" ]]; then
  echo "Refusing to overwrite existing path without Contents/Info.plist: $OUT_APP" >&2
  exit 2
fi

if [[ -z "$SIGN_ID" ]]; then
  if security find-identity -v -p codesigning 2>/dev/null | grep -Fq '"OneNod Local Code Signing"'; then
    SIGN_ID="OneNod Local Code Signing"
  else
    SIGN_ID="-"
  fi
fi

PARENT_DIR="$(dirname "$OUT_APP")"
mkdir -p "$PARENT_DIR"
STAGE_DIR="$(mktemp -d "$PARENT_DIR/.onenod-system-auth-stage.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
STAGE_APP="$STAGE_DIR/$(basename "$OUT_APP")"
mkdir -p "$STAGE_APP/Contents/MacOS"

cat > "$STAGE_APP/Contents/Info.plist" <<'PLIST'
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
  "$SRC" -o "$STAGE_APP/Contents/MacOS/OneNodSystemAuth"

if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --sign "-" --identifier "dev.onenod.system-auth" "$STAGE_APP"
else
  # Bind designated requirement to the exact leaf certificate SHA-1 hash so a different
  # self-signed key sharing the same Common Name cannot inherit Keychain ACL or TCC trust.
  CERT_SHA1="$(security find-identity -v -p codesigning 2>/dev/null \
    | awk -v id="\"$SIGN_ID\"" '$0 ~ id { print $2; exit }')"
  if [[ -z "$CERT_SHA1" && "$SIGN_ID" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    CERT_SHA1="$SIGN_ID"
  fi
  if [[ -z "$CERT_SHA1" ]]; then
    echo "Could not resolve SHA-1 hash for code-signing identity: $SIGN_ID" >&2
    exit 1
  fi
  codesign --force --sign "$CERT_SHA1" --identifier "dev.onenod.system-auth" \
    --requirements "=designated => identifier \"dev.onenod.system-auth\" and certificate leaf = H\"$CERT_SHA1\"" \
    "$STAGE_APP"
fi

codesign --verify --deep --strict "$STAGE_APP"

BACKUP_APP=""
if [[ -e "$OUT_APP" ]]; then
  BACKUP_APP="$STAGE_DIR/previous.app"
  mv "$OUT_APP" "$BACKUP_APP"
fi
if ! mv "$STAGE_APP" "$OUT_APP"; then
  if [[ -n "$BACKUP_APP" && -e "$BACKUP_APP" ]]; then
    mv "$BACKUP_APP" "$OUT_APP" || true
  fi
  exit 1
fi

echo "Built and signed: $OUT_APP (identity: $SIGN_ID)"
