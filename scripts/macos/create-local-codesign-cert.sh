#!/usr/bin/env bash
set -euo pipefail

# Create a 10-year self-signed local macOS Code Signing certificate and import
# it into the current user's login keychain. Useful for personal multi-Mac use
# without a paid Apple Developer Program membership so Accessibility (TCC) and
# Keychain ACL grants persist across rebuilds and updates.

CERT_NAME="${1:-OneNod Local Code Signing}"
OUT_DIR="${2:-$HOME/.onenod/local-codesign}"
DAYS=3650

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

P12_PASS="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)"
P12_FILE="$OUT_DIR/onenod-local-codesign.p12"
CERT_FILE="$OUT_DIR/onenod-local-codesign.cer"

openssl x509 -in "$TMPDIR_WORK/cert.pem" -outform DER -out "$CERT_FILE"
openssl pkcs12 -export -legacy \
  -inkey "$TMPDIR_WORK/key.pem" \
  -in "$TMPDIR_WORK/cert.pem" \
  -name "$CERT_NAME" \
  -passout "pass:$P12_PASS" \
  -out "$P12_FILE"

chmod 600 "$P12_FILE" "$CERT_FILE"

KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
security import "$P12_FILE" -k "$KEYCHAIN" -P "$P12_PASS" -T /usr/bin/codesign -T /usr/bin/security

echo "Imported code-signing identity: $CERT_NAME"
echo "Certificate DER: $CERT_FILE"
echo "PKCS#12 backup:  $P12_FILE"
echo ""
echo "Next steps:"
echo "  1. Trust for Code Signing (triggers macOS trust prompt once):"
echo "     security add-trusted-cert -p codeSign -k \"$KEYCHAIN\" \"$CERT_FILE\""
echo "  2. Optionally back up $P12_FILE (and import on your other Mac) then remove it from disk."
echo "     (Passphrase printed only if you pass --show-passphrase; otherwise set your own in Keychain Access.)"
if [[ "${3:-}" == "--show-passphrase" ]]; then
  echo "  PKCS#12 passphrase: $P12_PASS"
fi
