#!/usr/bin/env bash
# Private certificate authority for device certificates (mTLS). It lives on the
# Mac next to bb; its key never leaves this Mac.
#
#   ./ca.sh init <domain>       create the CA and an empty revocation list
#   ./ca.sh issue <device>      issue a device certificate and a .p12 for iPhone, Android or a Mac
#   ./ca.sh revoke <device>     revoke a device and refresh the revocation list
#   ./ca.sh list                list devices and their expiry dates
#   ./ca.sh crl                 refresh the revocation list
#   ./ca.sh device-pins         print SHA-256 fingerprints of valid devices (used by setup-mac.sh)
#
# After issue or revoke run ./setup-mac.sh reload: the Mac lets in only listed devices.
#
# The CA is name-constrained to <domain>: even with a stolen key it cannot sign a
# certificate for any other site.
#
# Environment:
#   BB_RELAY_DIR   relay directory (default ~/.bb-selfhost-mtls)
#   BB_CA_DIR      CA directory (default $BB_RELAY_DIR/ca)
#   BB_CA_PASS     CA key passphrase for scripted runs; without it the script asks once in the terminal
#   BB_P12_PASS    .p12 password; without it a random one goes to p12-password.txt next to the .p12
#   OPENSSL        OpenSSL 3 binary (default: Homebrew openssl@3, then openssl from PATH)
set -euo pipefail

RELAY_DIR="${BB_RELAY_DIR:-$HOME/.bb-selfhost-mtls}"
# openssl.cnf reads CA_DIR from the environment, so the CA folder can be moved.
export CA_DIR="${BB_CA_DIR:-$RELAY_DIR/ca}"
CA_NAME="bb private CA"
CA_DAYS=3650
DEVICE_DAYS=825
CRL_DAYS=3650

# With BB_CA_PASS nothing is asked, so stdin is closed: OpenSSL opens the console even then
# and fails when stdin is a socket, as it is under some agent tools.
if [ -n "${BB_CA_PASS:-}" ]; then exec </dev/null; fi

if [ -z "${OPENSSL:-}" ]; then
  OPENSSL=openssl
  for candidate in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    if [ -x "$candidate" ]; then OPENSSL="$candidate"; break; fi
  done
fi

die() {
  echo "error: $*" >&2
  exit 1
}

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0" >&2
  exit 2
}

require_openssl3() {
  "$OPENSSL" version | grep -q '^OpenSSL 3' ||
    die "OpenSSL 3 is required, found: $("$OPENSSL" version). On macOS: brew install openssl@3"
}

# Every openssl call reads the passphrase from BB_CA_PASS, so a run asks for it at most once.
need_ca_pass() {
  if [ -z "${BB_CA_PASS:-}" ]; then
    [ -t 0 ] || die "BB_CA_PASS is empty and there is no terminal to ask for the CA passphrase"
    read -r -s -p "CA passphrase: " BB_CA_PASS
    echo >&2
  fi
  export BB_CA_PASS
}

require_ca() {
  [ -f "$CA_DIR/ca.crt" ] && [ -f "$CA_DIR/domain" ] || die "no CA in $CA_DIR; run: $0 init <domain>"
}

device_dir() {
  local name="$1"
  # The name becomes a DNS label inside the CA's domain.
  [[ "$name" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]] ||
    die "device name must be lowercase letters, digits and '-': $name"
  printf '%s/devices/%s' "$CA_DIR" "$name"
}

write_config() {
  local domain="$1"
  cat >"$CA_DIR/openssl.cnf" <<EOF
[ ca ]
default_ca = bb_ca

[ bb_ca ]
dir              = \$ENV::CA_DIR
database         = \$dir/index.txt
new_certs_dir    = \$dir/newcerts
certificate      = \$dir/ca.crt
private_key      = \$dir/private/ca.key
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
default_md       = sha256
default_days     = $DEVICE_DAYS
default_crl_days = $CRL_DAYS
policy           = bb_policy
unique_subject   = no
copy_extensions  = none

[ bb_policy ]
commonName = supplied

[ req ]
distinguished_name = req_dn
prompt             = no

[ req_dn ]
CN = $CA_NAME

[ v3_ca ]
basicConstraints     = critical, CA:true, pathlen:0
keyUsage             = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints      = critical, permitted;DNS:$domain
EOF
}

cmd_init() {
  local domain
  domain="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
  [ -n "$domain" ] || die "usage: $0 init <domain>"
  [[ "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || die "invalid domain: $domain"
  require_openssl3
  [ ! -e "$CA_DIR/ca.crt" ] || die "a CA already exists in $CA_DIR"
  if [ -z "${BB_CA_PASS:-}" ]; then
    echo "Choose the CA passphrase. It encrypts the CA key; every issue and revoke asks for it."
    need_ca_pass
    local again
    read -r -s -p "Repeat it: " again
    echo >&2
    [ "$again" = "$BB_CA_PASS" ] || die "the passphrases differ"
  fi
  [ "${#BB_CA_PASS}" -ge 8 ] || die "the CA passphrase needs at least 8 characters"
  export BB_CA_PASS
  umask 077
  mkdir -p "$CA_DIR/private" "$CA_DIR/newcerts" "$CA_DIR/devices"
  : >"$CA_DIR/index.txt"
  echo 1000 >"$CA_DIR/serial"
  echo 1000 >"$CA_DIR/crlnumber"
  printf '%s\n' "$domain" >"$CA_DIR/domain"
  write_config "$domain"
  "$OPENSSL" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -aes-256-cbc \
    -pass env:BB_CA_PASS -out "$CA_DIR/private/ca.key"
  "$OPENSSL" req -config "$CA_DIR/openssl.cnf" -new -x509 -days "$CA_DAYS" \
    -key "$CA_DIR/private/ca.key" -passin env:BB_CA_PASS -extensions v3_ca -out "$CA_DIR/ca.crt"
  chmod 644 "$CA_DIR/ca.crt"
  cmd_crl
  echo "CA for $domain is ready in $CA_DIR. The private/ folder never leaves this Mac."
}

cmd_issue() {
  local name="${1:-}"
  [ -n "$name" ] || die "usage: $0 issue <device>"
  require_openssl3
  require_ca
  need_ca_pass
  local dir domain new
  dir="$(device_dir "$name")"
  domain="$(cat "$CA_DIR/domain")"
  [ ! -e "$dir" ] || die "device '$name' already exists; revoke it first or pick another name"
  umask 077
  # Built aside and moved into place at the end, so a failed run leaves nothing half-made.
  new="$CA_DIR/devices/.new-$name"
  rm -rf "$new"
  mkdir -p "$new"
  # The name constraint covers client certificates too, so each carries a name inside the domain.
  cat >"$new/ext.cnf" <<EOF
[ device ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
subjectAltName         = DNS:$name.devices.$domain
EOF
  "$OPENSSL" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$new/key.pem"
  "$OPENSSL" req -new -key "$new/key.pem" -subj "/CN=$name" -out "$new/csr.pem"
  "$OPENSSL" ca -batch -config "$CA_DIR/openssl.cnf" -extfile "$new/ext.cnf" -extensions device \
    -passin env:BB_CA_PASS -in "$new/csr.pem" -out "$new/cert.pem" -notext
  rm -f "$new/csr.pem" "$new/ext.cnf"

  local generated=0
  if [ -z "${BB_P12_PASS:-}" ]; then
    BB_P12_PASS="$("$OPENSSL" rand -hex 12)"
    generated=1
  fi
  export BB_P12_PASS
  # 3DES with a SHA-1 MAC: the PKCS#12 flavour that macOS Keychain, iOS and Android import reliably.
  "$OPENSSL" pkcs12 -export -name "bb $name" \
    -inkey "$new/key.pem" -in "$new/cert.pem" -certfile "$CA_DIR/ca.crt" \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
    -passout env:BB_P12_PASS -out "$new/$name.p12"
  # The password goes to a file, not the screen, so it stays out of terminal and agent logs.
  if [ "$generated" -eq 1 ]; then printf '%s\n' "$BB_P12_PASS" >"$new/p12-password.txt"; fi
  mv "$new" "$dir"

  echo "Issued '$name' (valid $DEVICE_DAYS days):"
  echo "  $dir/$name.p12   install on the device"
  if [ "$generated" -eq 1 ]; then echo "  $dir/p12-password.txt   its password"; fi
  echo "  $dir/cert.pem and key.pem   for check.sh"
  echo "Let the device in: ./setup-mac.sh reload"
}

cmd_revoke() {
  local name="${1:-}"
  [ -n "$name" ] || die "usage: $0 revoke <device>"
  require_openssl3
  require_ca
  local dir
  dir="$(device_dir "$name")"
  [ -f "$dir/cert.pem" ] || die "no certificate for device '$name'"
  need_ca_pass
  "$OPENSSL" ca -config "$CA_DIR/openssl.cnf" -passin env:BB_CA_PASS -revoke "$dir/cert.pem"
  mv "$dir" "$CA_DIR/devices/.revoked-$name-$(date +%Y%m%d-%H%M%S)"
  cmd_crl
  echo "Revoked '$name'. Apply it: ./setup-mac.sh reload"
}

cmd_crl() {
  require_openssl3
  require_ca
  need_ca_pass
  "$OPENSSL" ca -config "$CA_DIR/openssl.cnf" -passin env:BB_CA_PASS -gencrl -out "$CA_DIR/crl.pem"
  chmod 644 "$CA_DIR/crl.pem"
  echo "Revocation list: $CA_DIR/crl.pem (valid $CRL_DAYS days)"
}

# Valid devices: signed by this CA and not revoked. Others are skipped with a note on stderr.
valid_device_certs() {
  local cert
  for cert in "$CA_DIR"/devices/*/cert.pem; do
    [ -f "$cert" ] || continue
    if "$OPENSSL" verify -purpose sslclient -CAfile "$CA_DIR/ca.crt" -CRLfile "$CA_DIR/crl.pem" \
      -crl_check "$cert" >/dev/null 2>&1; then
      printf '%s\n' "$cert"
    else
      echo "skipped invalid device certificate: $cert" >&2
    fi
  done
}

cmd_list() {
  require_openssl3
  require_ca
  local cert
  while IFS= read -r cert; do
    printf '%-24s %s\n' "$(basename "$(dirname "$cert")")" \
      "$("$OPENSSL" x509 -in "$cert" -noout -enddate | cut -d= -f2)"
  done < <(valid_device_certs)
}

cmd_device_pins() {
  require_openssl3
  require_ca
  "$OPENSSL" crl -in "$CA_DIR/crl.pem" -CAfile "$CA_DIR/ca.crt" -noout >/dev/null 2>&1 ||
    die "the revocation list does not verify against the CA: $CA_DIR/crl.pem"
  local cert
  while IFS= read -r cert; do
    "$OPENSSL" x509 -in "$cert" -outform DER | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1
  done < <(valid_device_certs)
}

main() {
  local command="${1:-}"
  shift || true
  case "$command" in
  init) cmd_init "$@" ;;
  issue) cmd_issue "$@" ;;
  revoke) cmd_revoke "$@" ;;
  list) cmd_list ;;
  crl) cmd_crl ;;
  device-pins) cmd_device_pins ;;
  *) usage ;;
  esac
}

main "$@"
