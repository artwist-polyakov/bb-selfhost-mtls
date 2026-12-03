#!/usr/bin/env bash
# Checks the relay from outside: strangers are refused before TLS ends, a listed
# device reaches bb, bb's service routes stay closed and WebSocket upgrades work.
#
#   ./check.sh --url https://bb.example.com --cert <device cert.pem> --key <device key.pem>
#              [--revoked-cert <cert.pem> --revoked-key <key.pem>]
#              [--unlisted-cert <cert.pem> --unlisted-key <key.pem>]
#              [--ca <CA bundle for the site certificate>] [-- <extra curl options>]
#
# Device certificates live in ~/.bb-selfhost-mtls/ca/devices/<name>/. The site
# certificate is checked against the system roots unless --ca is given.
# curl: CURL=... when set, else Homebrew curl, else curl from PATH. The curl that ships
# with macOS cannot present device certificates here, so on macOS Homebrew curl is required.
set -euo pipefail

URL=""
CA=""
CERT=""
KEY=""
REVOKED_CERT=""
REVOKED_KEY=""
UNLISTED_CERT=""
UNLISTED_KEY=""
EXTRA=()
FAILED=0

die() {
  echo "error: $*" >&2
  exit 2
}

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
  --url) URL="${2:?--url needs a value}"; URL="${URL%/}"; shift 2 ;;
  --ca) CA="${2:?--ca needs a value}"; shift 2 ;;
  --cert) CERT="${2:?--cert needs a value}"; shift 2 ;;
  --key) KEY="${2:?--key needs a value}"; shift 2 ;;
  --revoked-cert) REVOKED_CERT="${2:?--revoked-cert needs a value}"; shift 2 ;;
  --revoked-key) REVOKED_KEY="${2:?--revoked-key needs a value}"; shift 2 ;;
  --unlisted-cert) UNLISTED_CERT="${2:?--unlisted-cert needs a value}"; shift 2 ;;
  --unlisted-key) UNLISTED_KEY="${2:?--unlisted-key needs a value}"; shift 2 ;;
  --) shift; EXTRA=("$@"); break ;;
  *) die "unknown option: $1" ;;
  esac
done
[ -n "$URL" ] && [ -f "$CERT" ] && [ -f "$KEY" ] || usage
[ -z "$CA" ] || [ -f "$CA" ] || die "no such file: $CA"
# A missing file also ends in "no TLS answer", which would pass the revoked check falsely.
if [ -n "$REVOKED_CERT$REVOKED_KEY" ]; then
  [ -f "$REVOKED_CERT" ] && [ -f "$REVOKED_KEY" ] || die "--revoked-cert and --revoked-key must both be existing files"
fi
if [ -n "$UNLISTED_CERT$UNLISTED_KEY" ]; then
  [ -f "$UNLISTED_CERT" ] && [ -f "$UNLISTED_KEY" ] || die "--unlisted-cert and --unlisted-key must both be existing files"
fi

if [ -z "${CURL:-}" ]; then
  CURL=curl
  for candidate in /opt/homebrew/opt/curl/bin/curl /usr/local/opt/curl/bin/curl; do
    if [ -x "$candidate" ]; then CURL="$candidate"; break; fi
  done
  if [ "$CURL" = curl ] && [ "$(uname -s)" = Darwin ]; then
    die "the curl that ships with macOS cannot present device certificates; run: brew install curl"
  fi
fi
echo "curl: $CURL"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Prints "<status> <first 120 bytes of the body>"; 000 means no HTTP answer at all.
probe() {
  local status ca=()
  [ -z "$CA" ] || ca=(--cacert "$CA")
  rm -f "$TMP/body"
  status="$("$CURL" -s --http1.1 --max-time 8 ${ca[@]+"${ca[@]}"} -o "$TMP/body" -w '%{http_code}' \
    ${EXTRA[@]+"${EXTRA[@]}"} "$@" || true)"
  printf '%s %s' "$status" "$(head -c 120 "$TMP/body" 2>/dev/null | LC_ALL=C tr -d '\000\r\n')"
}

expect() {
  local name="$1" want="$2" got="$3"
  # shellcheck disable=SC2053
  if [[ "$got" == $want ]]; then
    echo "PASS  $name"
  else
    echo "FAIL  $name: expected $want, got: $got"
    FAILED=1
  fi
}

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=stranger" \
  -keyout "$TMP/stranger.key" -out "$TMP/stranger.crt" >/dev/null 2>&1
device=(--cert "$CERT" --key "$KEY")
websocket=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13"
  -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")

expect "no certificate: refused during TLS" "000*" "$(probe "$URL/health")"
expect "stranger's certificate: refused during TLS" "000*" \
  "$(probe --cert "$TMP/stranger.crt" --key "$TMP/stranger.key" "$URL/health")"
if [ -n "$REVOKED_CERT" ]; then
  expect "revoked device: refused during TLS" "000*" \
    "$(probe --cert "$REVOKED_CERT" --key "$REVOKED_KEY" "$URL/health")"
fi
if [ -n "$UNLISTED_CERT" ]; then
  expect "device not in the list: 403" "403*" \
    "$(probe --cert "$UNLISTED_CERT" --key "$UNLISTED_KEY" "$URL/health")"
fi
expect "device: bb is alive" '200*"ok":*true*' "$(probe "${device[@]}" "$URL/health")"
expect "device: API answers" "200*currentVersion*" "$(probe "${device[@]}" "$URL/api/v1/system/version")"
expect "device: app page loads" "200*" "$(probe "${device[@]}" "$URL/")"
expect "device: realtime upgrades to WebSocket" "101*" "$(probe "${device[@]}" "${websocket[@]}" "$URL/ws")"
expect "device: /internal closed" "403*" "$(probe "${device[@]}" "$URL/internal/hosts/enroll")"
expect "device: encoded /internal closed" "403*" "$(probe "${device[@]}" --path-as-is "$URL/%69nternal/hosts/enroll")"
expect "device: /install.sh closed" "403*" "$(probe "${device[@]}" "$URL/install.sh")"
expect "device: another site name refused" "403*" \
  "$(probe "${device[@]}" -H "Host: other.example" "$URL/health")"

if [ "$FAILED" -eq 0 ]; then
  echo "All checks passed."
else
  echo "Some checks failed. 403 forbidden_host or forbidden_origin from bb means BB_APP_URL on the Mac is not $URL."
  exit 1
fi
