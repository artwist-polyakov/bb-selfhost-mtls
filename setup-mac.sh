#!/usr/bin/env bash
# Mac side of the relay. HAProxy ends TLS and checks device certificates in front
# of the local bb, an SSH reverse tunnel publishes it on the VPS, and certbot keeps
# the site's Let's Encrypt certificate fresh. They run as launchd agents of this
# user: they start at login and restart on failure.
#
#   ./setup-mac.sh key         print the tunnel's SSH public key (creates it once)
#   ./setup-mac.sh install --domain bb.example.com --vps bbrelay@203.0.113.10 [--port 43480] [--ssh-port 22] [--bb-port 38886]
#                              (a repeated install keeps the earlier settings unless options change them)
#   ./setup-mac.sh reload      let in the current device list after ./ca.sh issue or revoke
#   ./setup-mac.sh renew       renew the site certificate when due (launchd runs it twice a day)
#   ./setup-mac.sh tunnel ...  hold the SSH tunnel with the given ssh options (launchd runs it)
#   ./setup-mac.sh status      services, whether the public address reaches this Mac, certificate and devices;
#                              fails when it does not
#   ./setup-mac.sh uninstall   stop the services and remove BB_APP_URL from bb; keeps the CA, keys and certificate
#
# Re-run install after updating these files. bb keeps running: install changes only
# its BB_APP_URL, which bb applies live.
#
# Environment: BB_RELAY_DIR (default ~/.bb-selfhost-mtls), BB_CA_DIR (default
# $BB_RELAY_DIR/ca), BB_DATA_DIR (bb data, default ~/.bb), BB_APP_JS (bb-app CLI,
# default: the one inside /Applications/bb.app), ACME_SERVER (ACME directory for the
# first certificate, default Let's Encrypt; for example its staging directory).
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
RELAY_DIR="${BB_RELAY_DIR:-$HOME/.bb-selfhost-mtls}"
CA_DIR="${BB_CA_DIR:-$RELAY_DIR/ca}"
BB_DATA_DIR="${BB_DATA_DIR:-$HOME/.bb}"
BB_APP_JS="${BB_APP_JS:-/Applications/bb.app/Contents/Resources/app.asar.unpacked/node_modules/bb-app/dist/bb-app.js}"
CONF="$RELAY_DIR/relay.conf"
KEY="$RELAY_DIR/ssh/tunnel_ed25519"
KNOWN_HOSTS="$RELAY_DIR/ssh/known_hosts"
ACME_DIR="$RELAY_DIR/acme"
LOG_DIR="$RELAY_DIR/logs"
BIN_DIR="$RELAY_DIR/bin"
SITE_PEM="$RELAY_DIR/site.pem"
DEVICES="$RELAY_DIR/devices.sha256"
HAPROXY_CFG="$RELAY_DIR/haproxy.cfg"
AGENTS_DIR="$HOME/Library/LaunchAgents"
LABEL=local.bb-selfhost-mtls
GUI="gui/$(id -u)"

die() {
  echo "error: $*" >&2
  exit 1
}

step() {
  echo
  echo "==> $*"
}

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$SCRIPT" >&2
  exit 2
}

load_conf() {
  [ -f "$CONF" ] || die "not installed: no $CONF; run ./setup-mac.sh install first"
  # shellcheck source=/dev/null
  . "$CONF"
  ACME_PORT=$((PORT + 1))
}

write_conf() {
  {
    printf 'DOMAIN=%q\n' "$DOMAIN"
    printf 'VPS=%q\n' "$VPS"
    printf 'PORT=%q\n' "$PORT"
    printf 'SSH_PORT=%q\n' "$SSH_PORT"
    printf 'BB_PORT=%q\n' "$BB_PORT"
    printf 'HAPROXY=%q\n' "$HAPROXY"
    printf 'OPENSSL=%q\n' "$OPENSSL"
    printf 'CERTBOT=%q\n' "$CERTBOT"
  } >"$CONF"
}

# Finds Homebrew's haproxy, openssl@3 and certbot, installing what is missing.
find_tools() {
  local prefix formula missing=""
  command -v brew >/dev/null || die "Homebrew is required: https://brew.sh"
  prefix="$(brew --prefix)"
  for formula in haproxy openssl@3 certbot; do
    [ -d "$prefix/opt/$formula" ] || missing="$missing $formula"
  done
  if [ -n "$missing" ]; then
    step "brew install$missing"
    # shellcheck disable=SC2086
    (umask 022 && brew install $missing)
  fi
  HAPROXY="$prefix/opt/haproxy/bin/haproxy"
  OPENSSL="$prefix/opt/openssl@3/bin/openssl"
  CERTBOT="$prefix/opt/certbot/bin/certbot"
  for formula in "$HAPROXY" "$OPENSSL" "$CERTBOT"; do
    [ -x "$formula" ] || die "missing $formula"
  done
}

# launchd agents cannot read Desktop, Documents, Downloads or cloud folders (macOS privacy protection).
require_agent_readable() {
  local dir
  for dir in "$RELAY_DIR" "$CA_DIR"; do
    case "$dir/" in
    /*) ;;
    *) die "BB_RELAY_DIR and BB_CA_DIR must be absolute paths: $dir" ;;
    esac
    case "$dir/" in
    "$HOME"/Desktop/* | "$HOME"/Documents/* | "$HOME"/Downloads/* | "$HOME"/Library/CloudStorage/* | "$HOME/Library/Mobile Documents"/*)
      die "$dir is in a folder macOS hides from background services; use another place (default ~/.bb-selfhost-mtls)" ;;
    esac
  done
}

require_bb_app() {
  command -v node >/dev/null || die "Node.js is required to change bb settings: brew install node"
  [ -f "$BB_APP_JS" ] || die "bb-app not found at $BB_APP_JS; set BB_APP_JS to the bb-app.js of your bb"
}

# Runs bb's own settings tool against this bb; an explicit --server-url wins over BB_SERVER_URL
# that agents inside bb inherit.
bb_app() {
  node "$BB_APP_JS" "$@" --data-dir "$BB_DATA_DIR" --server-url "http://127.0.0.1:$BB_PORT"
}

xml() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

agent_loaded() {
  launchctl print "$GUI/$LABEL.$1" >/dev/null 2>&1
}

agent_pid() {
  launchctl print "$GUI/$LABEL.$1" 2>/dev/null | awk '$1 == "pid" { print $3; exit }' || true
}

stop_agent() {
  local name="$1"
  agent_loaded "$name" || return 0
  launchctl bootout "$GUI/$LABEL.$name" 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    agent_loaded "$name" || return 0
    sleep 0.5
  done
  die "launchd did not stop $LABEL.$name"
}

# write_agent <name> <keepalive|seconds> <program> [args...] writes the launchd plist and
# starts the agent unless it already runs with the same plist. Sets AGENT_STARTED to 1 or 0.
write_agent() {
  local name="$1" schedule="$2" arg
  shift 2
  local plist="$AGENTS_DIR/$LABEL.$name.plist" new="$RELAY_DIR/agent.plist.new"
  {
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
      '<plist version="1.0">' '<dict>'
    printf '    <key>Label</key>\n    <string>%s</string>\n' "$LABEL.$name"
    printf '    <key>ProgramArguments</key>\n    <array>\n'
    for arg in "$@"; do printf '        <string>%s</string>\n' "$(xml "$arg")"; done
    printf '    </array>\n'
    printf '    <key>EnvironmentVariables</key>\n    <dict>\n'
    printf '        <key>BB_RELAY_DIR</key>\n        <string>%s</string>\n' "$(xml "$RELAY_DIR")"
    printf '        <key>BB_CA_DIR</key>\n        <string>%s</string>\n' "$(xml "$CA_DIR")"
    printf '    </dict>\n'
    printf '    <key>RunAtLoad</key>\n    <true/>\n'
    if [ "$schedule" = keepalive ]; then
      printf '    <key>KeepAlive</key>\n    <true/>\n'
    else
      printf '    <key>StartInterval</key>\n    <integer>%s</integer>\n' "$schedule"
    fi
    printf '    <key>ThrottleInterval</key>\n    <integer>10</integer>\n'
    printf '    <key>StandardOutPath</key>\n    <string>%s</string>\n' "$(xml "$LOG_DIR/$name.log")"
    printf '    <key>StandardErrorPath</key>\n    <string>%s</string>\n' "$(xml "$LOG_DIR/$name.log")"
    printf '%s\n' '</dict>' '</plist>'
  } >"$new"
  plutil -lint "$new" >/dev/null || die "invalid launchd plist for $LABEL.$name"
  AGENT_STARTED=0
  if cmp -s "$new" "$plist" && agent_loaded "$name"; then
    rm -f "$new"
    return 0
  fi
  stop_agent "$name"
  mv "$new" "$plist"
  launchctl bootstrap "$GUI" "$plist"
  AGENT_STARTED=1
}

# Prints the network interface that reaches the VPS past any VPN on this Mac, if the VPS answers there.
# A VPN client accepts connections itself, even when the server behind it is silent, and drops them
# while the Mac sleeps. en* is Wi-Fi, Ethernet or a phone on a cable; VPN interfaces have other names.
direct_interface() {
  local interface greeting
  interface="$(netstat -rn -f inet | awk '$1 == "default" && $4 ~ /^en[0-9]+$/ { print $4; exit }' || true)"
  [ -n "$interface" ] || return 0
  greeting="$(nc -b "$interface" -G 5 -w 5 "${VPS#*@}" "$SSH_PORT" </dev/null 2>/dev/null | head -c 4 || true)"
  if [ "$greeting" = "SSH-" ]; then echo "$interface"; fi
}

# Waits until the tunnel keeps running for 25 s: up to 10 s to pick the way to the VPS, then ssh quits
# within 10 s when the VPS does not answer (ConnectTimeout) and at once when the login or a port
# forward fails (ExitOnForwardFailure), and launchd starts it again.
wait_for_tunnel() {
  local pid last="" stable=0
  for _ in $(seq 1 90); do
    pid="$(agent_pid tunnel)"
    if [ -n "$pid" ] && [ "$pid" = "$last" ]; then stable=$((stable + 1)); else stable=0; fi
    last="$pid"
    [ "$stable" -lt 25 ] || return 0
    sleep 1
  done
  tail -n 20 "$LOG_DIR/tunnel.log" >&2 || true
  # A failing tunnel would retry every 10 s and could get this Mac banned by fail2ban on the VPS.
  stop_agent tunnel
  die "the SSH tunnel to $VPS does not stay up; see the log above, fix it and run install again"
}

issue_site_cert() {
  local server=()
  if [ -n "${ACME_SERVER:-}" ]; then server=(--server "$ACME_SERVER"); fi
  PYTHONWARNINGS=ignore "$CERTBOT" certonly --non-interactive --agree-tos --register-unsafely-without-email \
    --standalone --preferred-challenges http --http-01-address 127.0.0.1 --http-01-port "$ACME_PORT" \
    --cert-name "$DOMAIN" -d "$DOMAIN" ${server[@]+"${server[@]}"} \
    --config-dir "$ACME_DIR/config" --work-dir "$ACME_DIR/work" --logs-dir "$ACME_DIR/logs"
}

# render_config <site.pem> prints the HAProxy config that serves the given certificate bundle.
render_config() {
  cat <<EOF
# Generated by setup-mac.sh; change the script, not this file.
global
    maxconn 96
    maxconnrate 15
    # No TLS session reuse: every connection shows its device certificate again,
    # so a revoked device is out as soon as the rules reload.
    tune.ssl.cachesize 0
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    # After a reload, connections opened under the old rules close within 15 s.
    hard-stop-after 15s

defaults
    mode http
    timeout connect 4s
    timeout client 90s
    # Includes the time a person may take to pick a certificate on the device.
    timeout client-hs 30s
    timeout server 90s
    timeout http-request 12s
    timeout tunnel 1d

frontend devices
    bind 127.0.0.1:$PORT ssl crt "$1" ca-file "$CA_DIR/ca.crt" crl-file "$CA_DIR/crl.pem" verify required alpn h2,http/1.1
    # Only listed devices, checked on every request.
    acl listed_device ssl_c_der,sha2(256),hex -i -f "$DEVICES"
    http-request deny deny_status 403 unless listed_device
    acl own_host hdr(host) -i $DOMAIN $DOMAIN:443
    http-request deny deny_status 403 unless own_host
    # Paths are checked decoded. Undecodable ones, dot segments and backslashes are refused:
    # bb would resolve them, and they could lead to the closed routes below.
    acl decodable path,url_dec -m found
    acl odd_path path,url_dec -m reg (^|/)\\.\\.?(/|\$)
    acl odd_path path,url_dec -m sub \\\\
    http-request deny deny_status 400 if !decodable || odd_path
    # bb's service routes stay closed: host enrollment and installers.
    acl service_path path,url_dec -m reg -i ^/+(internal|install)(/+|\$) ^/+install\\.(sh|ps1)\$
    http-request deny deny_status 403 if service_path
    http-request set-header Host $DOMAIN
    http-request del-header Forwarded
    http-request del-header X-Forwarded-For
    http-request del-header X-Real-IP
    http-request set-header X-Forwarded-Host $DOMAIN
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Port 443
    http-response set-header Alt-Svc clear
    default_backend bb

backend bb
    server bb 127.0.0.1:$BB_PORT
EOF
}

write_devices() {
  BB_CA_DIR="$CA_DIR" OPENSSL="$OPENSSL" "$SCRIPT_DIR/ca.sh" device-pins >"$DEVICES.new"
  mv "$DEVICES.new" "$DEVICES"
}

# Puts the current Let's Encrypt certificate into site.pem when it changed. Sets SITE_CHANGED.
publish_site_cert() {
  local live="$ACME_DIR/config/live/$DOMAIN"
  SITE_CHANGED=0
  [ -f "$live/fullchain.pem" ] || die "no certificate in $live"
  "$OPENSSL" x509 -in "$live/cert.pem" -noout -checkhost "$DOMAIN" | grep -q 'does match' ||
    die "$live/cert.pem is not for $DOMAIN"
  cat "$live/fullchain.pem" "$live/privkey.pem" >"$SITE_PEM.new"
  if cmp -s "$SITE_PEM.new" "$SITE_PEM"; then
    rm -f "$SITE_PEM.new"
    return 0
  fi
  [ -f "$DEVICES" ] || write_devices
  render_config "$SITE_PEM.new" >"$HAPROXY_CFG.check"
  "$HAPROXY" -c -q -f "$HAPROXY_CFG.check" || die "HAProxy rejects the new certificate: $SITE_PEM.new"
  rm -f "$HAPROXY_CFG.check"
  mv "$SITE_PEM.new" "$SITE_PEM"
  SITE_CHANGED=1
}

apply_config() {
  write_devices
  render_config "$SITE_PEM" >"$HAPROXY_CFG.new"
  "$HAPROXY" -c -q -f "$HAPROXY_CFG.new" || die "HAProxy rejects the config: $HAPROXY_CFG.new"
  mv "$HAPROXY_CFG.new" "$HAPROXY_CFG"
}

# Reloads HAProxy without dropping connections; starts it if its process is not running.
reload_haproxy() {
  agent_loaded haproxy || die "the HAProxy agent is not running; run ./setup-mac.sh install"
  if [ -n "$(agent_pid haproxy)" ]; then
    launchctl kill SIGUSR2 "$GUI/$LABEL.haproxy"
  else
    launchctl kickstart "$GUI/$LABEL.haproxy"
  fi
}

# Succeeds when host:port answers with the certificate from site.pem, that is, when it leads to this
# Mac's HAProxy. The certificate comes before the device check, so no device key is needed.
serves_site_cert() {
  local got
  # openssl has no connection timeout of its own.
  got="$(perl -e 'alarm shift; exec @ARGV' 10 "$OPENSSL" s_client -connect "$1" -servername "$DOMAIN" </dev/null 2>/dev/null |
    "$OPENSSL" x509 -noout -fingerprint -sha256 2>/dev/null || true)"
  [ -n "$got" ] && [ "$got" = "$("$OPENSSL" x509 -in "$SITE_PEM" -noout -fingerprint -sha256 2>/dev/null)" ]
}

# A running tunnel can still lead nowhere: only the whole way from the internet tells. The way out of
# this Mac may go through a VPN that drops some connections, so one failure proves nothing.
reaches_this_mac() {
  for _ in 1 2 3; do
    if serves_site_cert "$DOMAIN:443"; then return 0; fi
  done
  return 1
}

# Waits until HAProxy serves the certificate from site.pem.
verify_served_cert() {
  for _ in $(seq 1 40); do
    if serves_site_cert "127.0.0.1:$PORT"; then return 0; fi
    sleep 0.5
  done
  tail -n 20 "$LOG_DIR/haproxy.log" >&2 || true
  die "HAProxy does not serve the current site certificate on 127.0.0.1:$PORT"
}

device_count() {
  awk 'END { print NR }' "$DEVICES"
}

cmd_key() {
  if [ ! -f "$KEY" ]; then
    mkdir -p "$(dirname "$KEY")"
    ssh-keygen -q -t ed25519 -N "" -C bb-selfhost-mtls -f "$KEY"
  fi
  cat "$KEY.pub"
}

cmd_install() {
  DOMAIN="" VPS="" PORT=43480 SSH_PORT=22 BB_PORT=38886
  if [ -f "$CONF" ]; then load_conf; fi
  while [ $# -gt 0 ]; do
    case "$1" in
    --domain) DOMAIN="$(printf '%s' "${2:?--domain needs a value}" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --vps) VPS="${2:?--vps needs a value}"; shift 2 ;;
    --port) PORT="${2:?--port needs a value}"; shift 2 ;;
    --ssh-port) SSH_PORT="${2:?--ssh-port needs a value}"; shift 2 ;;
    --bb-port) BB_PORT="${2:?--bb-port needs a value}"; shift 2 ;;
    *) die "unknown option: $1" ;;
    esac
  done
  [ -n "$DOMAIN" ] && [ -n "$VPS" ] || usage
  [[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || die "invalid domain: $DOMAIN"
  [[ "$VPS" =~ ^[a-z_][a-z0-9_-]*@[A-Za-z0-9.:-]+$ ]] || die "--vps must look like bbrelay@203.0.113.10: $VPS"
  [[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65534 ] || die "--port must be 1024-65534"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && [[ "$BB_PORT" =~ ^[0-9]+$ ]] || die "ports must be numbers"
  ACME_PORT=$((PORT + 1))
  [ "$(uname -s)" = Darwin ] || die "setup-mac.sh is for macOS"
  [ -f "$CA_DIR/ca.crt" ] || die "no CA in $CA_DIR; run ./ca.sh init $DOMAIN first"
  [ "$(cat "$CA_DIR/domain")" = "$DOMAIN" ] || die "the CA in $CA_DIR is for $(cat "$CA_DIR/domain"), not $DOMAIN"
  require_agent_readable
  require_bb_app
  find_tools

  mkdir -p "$RELAY_DIR" "$LOG_DIR" "$BIN_DIR" "$ACME_DIR" "$AGENTS_DIR"
  cmd_key >/dev/null
  write_conf
  if [ "$SCRIPT_DIR" != "$BIN_DIR" ]; then
    cp "$SCRIPT_DIR/setup-mac.sh" "$SCRIPT_DIR/ca.sh" "$BIN_DIR/"
  fi

  step "SSH tunnel to $VPS"
  write_agent tunnel keepalive "$BIN_DIR/setup-mac.sh" tunnel -F /dev/null -N -T -i "$KEY" -p "$SSH_PORT" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ExitOnForwardFailure=yes -o ConnectTimeout=10 \
    -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
    -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$KNOWN_HOSTS" \
    -R "127.0.0.1:$PORT:127.0.0.1:$PORT" -R "127.0.0.1:$ACME_PORT:127.0.0.1:$ACME_PORT" "$VPS"
  wait_for_tunnel
  local known_name="${VPS#*@}" fingerprint
  [ "$SSH_PORT" = 22 ] || known_name="[$known_name]:$SSH_PORT"
  fingerprint="$(ssh-keygen -l -F "$known_name" -f "$KNOWN_HOSTS" | awk '!/^#/ { print $3, "(" $2 ")"; exit }' || true)"
  [ -n "$fingerprint" ] || die "the tunnel runs, but $KNOWN_HOSTS has no key for $known_name"
  echo "Tunnel is up. VPS host key: $fingerprint"

  step "Site certificate for $DOMAIN"
  if [ -f "$ACME_DIR/config/live/$DOMAIN/fullchain.pem" ]; then
    echo "Already issued; renewal keeps it fresh."
  else
    issue_site_cert
  fi
  publish_site_cert

  step "HAProxy: TLS and device check on 127.0.0.1:$PORT"
  apply_config
  write_agent haproxy keepalive "$HAPROXY" -W -db -f "$HAPROXY_CFG"
  # An agent that was already running keeps its plist: it reloads the new config.
  if [ "$AGENT_STARTED" = 0 ]; then reload_haproxy; fi
  verify_served_cert

  step "Certificate renewal twice a day"
  write_agent renew 43200 "$BIN_DIR/setup-mac.sh" renew

  step "bb address"
  bb_app config set BB_APP_URL "https://$DOMAIN"

  echo
  echo "Installed: https://$DOMAIN serves this Mac's bb to listed devices ($(device_count) now)."
  if [ "$(device_count)" = 0 ]; then
    echo "No devices yet: ./ca.sh issue <name> && ./setup-mac.sh reload"
  fi
  echo "Check from here: ./check.sh --url https://$DOMAIN --cert $CA_DIR/devices/<name>/cert.pem --key $CA_DIR/devices/<name>/key.pem"
}

cmd_tunnel() {
  [ $# -gt 0 ] || usage
  load_conf
  local interface
  interface="$(direct_interface)"
  if [ -n "$interface" ]; then
    # Not ssh's own BindInterface: that binds to the address of the interface, and with packet forwarding
    # on (Internet Sharing, virtual machines) macOS may still send such a connection into the VPN.
    set -- -o "ProxyCommand=/usr/bin/nc -b $interface %h %p" "$@"
    echo "$(date '+%F %T') connecting to $VPS directly through $interface"
  else
    echo "$(date '+%F %T') connecting to $VPS by the default route"
  fi
  exec /usr/bin/ssh "$@"
}

cmd_reload() {
  load_conf
  apply_config
  reload_haproxy
  verify_served_cert
  echo "HAProxy reloaded. Listed devices: $(device_count)."
}

cmd_renew() {
  load_conf
  PYTHONWARNINGS=ignore "$CERTBOT" renew --quiet --no-random-sleep-on-renew \
    --http-01-address 127.0.0.1 --http-01-port "$ACME_PORT" \
    --config-dir "$ACME_DIR/config" --work-dir "$ACME_DIR/work" --logs-dir "$ACME_DIR/logs"
  publish_site_cert
  if [ "$SITE_CHANGED" = 1 ]; then
    apply_config
    reload_haproxy
    verify_served_cert
    echo "$(date '+%F %T') site certificate renewed"
  fi
}

cmd_status() {
  load_conf
  echo "https://$DOMAIN -> VPS $VPS -> 127.0.0.1:$PORT (HAProxy) -> bb on 127.0.0.1:$BB_PORT"
  local name state failed=0
  for name in tunnel haproxy renew; do
    state="$(launchctl print "$GUI/$LABEL.$name" 2>/dev/null | awk -F' = ' '
      $1 ~ /^\t(state|last exit code)$/ { sub(/^\t/, "", $1); out = out (out ? ", " : "") $1 " " $2 }
      END { print out }' || true)"
    printf '%-8s %s\n' "$name" "${state:-not loaded}"
  done
  if reaches_this_mac; then
    echo "https://$DOMAIN reaches this Mac"
  else
    failed=1
    echo "https://$DOMAIN does NOT reach this Mac"
  fi
  if [ -f "$SITE_PEM" ]; then
    echo "site certificate until $("$OPENSSL" x509 -in "$SITE_PEM" -noout -enddate | cut -d= -f2)"
  fi
  echo "listed devices: $(device_count)"
  for name in tunnel haproxy renew; do
    if [ -s "$LOG_DIR/$name.log" ]; then
      echo "--- $LOG_DIR/$name.log"
      tail -n 3 "$LOG_DIR/$name.log"
    fi
  done
  return "$failed"
}

cmd_uninstall() {
  local name
  for name in renew haproxy tunnel; do
    stop_agent "$name"
    rm -f "$AGENTS_DIR/$LABEL.$name.plist"
  done
  if [ -f "$CONF" ]; then
    load_conf
    require_bb_app
    if bb_app config list | grep -qxF "BB_APP_URL=https://$DOMAIN"; then
      bb_app config unset BB_APP_URL
    fi
  fi
  echo "Stopped. Kept $RELAY_DIR: the CA, device certificates, tunnel key and site certificate."
}

main() {
  local command="${1:-}"
  case "$command" in
  install | reload | renew | uninstall)
    # One change at a time: installs, reloads and renewals never overlap.
    if [ -z "${BB_SELFHOST_LOCKED:-}" ]; then
      mkdir -p "$RELAY_DIR"
      BB_SELFHOST_LOCKED=1 exec /usr/bin/lockf -k -t 600 "$RELAY_DIR/.lock" "$SCRIPT" "$@"
    fi
    ;;
  esac
  shift || true
  case "$command" in
  key) cmd_key ;;
  install) cmd_install "$@" ;;
  reload) cmd_reload ;;
  renew) cmd_renew ;;
  tunnel) cmd_tunnel "$@" ;;
  status) cmd_status ;;
  uninstall) cmd_uninstall ;;
  *) usage ;;
  esac
}

main "$@"
