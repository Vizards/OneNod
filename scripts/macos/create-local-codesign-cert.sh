#!/usr/bin/env bash
set -euo pipefail

# Create a 10-year self-signed local macOS Code Signing certificate and import
# it into the current user's login keychain. Useful for personal multi-Mac use
# without a paid Apple Developer Program membership so Accessibility (TCC) and
# Keychain ACL grants persist across rebuilds and updates.

CERT_NAME="${1:-OneNod Local Code Signing}"
OUT_DIR="${2:-$HOME/.onenod/local-codesign}"
DAYS=3650

umask 077
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

cat > "$TMPDIR_WORK/ext.cnf" <<EOF
[ req ]
distinguished_name = req_distinguished_name
x509_extensions = codesign_ext
prompt = no

[ req_distinguished_name ]
CN = $CERT_NAME

[ codesign_ext ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMPDIR_WORK/key.pem" \
  -out "$TMPDIR_WORK/cert.pem" \
  -days "$DAYS" \
  -config "$TMPDIR_WORK/ext.cnf" >/dev/null 2>&1

PASS_FILE="$TMPDIR_WORK/p12.pass"
openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24 > "$PASS_FILE"
chmod 600 "$PASS_FILE"

SHOW_PASS=false
if [[ "${3:-}" == "--show-passphrase" ]]; then
  SHOW_PASS=true
fi

if [[ "$SHOW_PASS" == true ]]; then
  P12_FILE="$OUT_DIR/onenod-local-codesign.p12"
else
  # Keep the random-passphrase PKCS#12 inside TMPDIR_WORK so no unrecoverable backup is left on disk.
  P12_FILE="$TMPDIR_WORK/onenod-local-codesign.p12"
fi
CERT_FILE="$OUT_DIR/onenod-local-codesign.cer"

openssl x509 -in "$TMPDIR_WORK/cert.pem" -outform DER -out "$CERT_FILE"

# OpenSSL 3 defaults to AES-256-CBC PKCS#12 which older macOS security import rejects without -legacy;
# macOS's built-in LibreSSL does not accept -legacy. Avoid empty Bash array expansion under Bash 3.2 + set -u.
if openssl version 2>/dev/null | grep -q '^OpenSSL 3\.'; then
  openssl pkcs12 -export -legacy \
    -inkey "$TMPDIR_WORK/key.pem" \
    -in "$TMPDIR_WORK/cert.pem" \
    -name "$CERT_NAME" \
    -passout "file:$PASS_FILE" \
    -out "$P12_FILE"
else
  openssl pkcs12 -export \
    -inkey "$TMPDIR_WORK/key.pem" \
    -in "$TMPDIR_WORK/cert.pem" \
    -name "$CERT_NAME" \
    -passout "file:$PASS_FILE" \
    -out "$P12_FILE"
fi

chmod 600 "$P12_FILE" "$CERT_FILE"

KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
# Pass the PKCS#12 passphrase to `security -i` over stdin so it never appears in process argv.
P12_PASS="$(cat "$PASS_FILE")"
printf 'import "%s" -k "%s" -P "%s" -T /usr/bin/codesign -T /usr/bin/security\n' \
  "$P12_FILE" "$KEYCHAIN" "$P12_PASS" | security -i

echo "Imported code-signing identity: $CERT_NAME"
echo "Certificate DER: $CERT_FILE"
if [[ "$SHOW_PASS" == true ]]; then
  echo "PKCS#12 backup:  $P12_FILE"
  echo "PKCS#12 passphrase: $P12_PASS"
fi
echo ""
echo "Next steps:"
echo "  1. Trust for Code Signing (triggers macOS trust prompt once):"
echo "     security add-trusted-cert -p codeSign -k \"$KEYCHAIN\" \"$CERT_FILE\""
if [[ "$SHOW_PASS" == true ]]; then
  echo "  2. Back up $P12_FILE with the passphrase printed above (for importing on another Mac), then delete $P12_FILE from disk."
else
  echo "  2. To transfer this signing identity to another Mac, export it from Keychain Access as a .p12 with a passphrase you choose."
fi
