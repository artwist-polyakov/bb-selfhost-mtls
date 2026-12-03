#!/usr/bin/env bash
# VPS side of the relay. Run as root on Debian 12+ or Ubuntu 22.04+.
#
#   ./setup-vps.sh install --domain bb.example.com --pubkey "ssh-ed25519 AAAA... bb-selfhost-mtls" [--port 43480] [--ssh-keys-only] [--tunnel-only]
#   ./setup-vps.sh status
#   ./setup-vps.sh uninstall
#
# install sets up:
#   - HAProxy on 443: TLS for <domain> goes to the Mac by the site name (SNI) and is
#     never decrypted here; per-address and total connection limits; the rest is dropped.
#   - HAProxy on 80: Let's Encrypt checks for <domain> go to the Mac, the rest moves to https.
#   - SSH user "bbrelay" whose key may only open two reverse ports on 127.0.0.1:
#     <port> for devices and <port+1> for Let's Encrypt. No shell, no other forwarding.
#   - fail2ban for SSH and automatic security updates. --ssh-keys-only also turns off
#     password logins, and only when root or the sudo user already has an SSH key.
# Ports 80 and 443 must be free. On a VPS that already serves sites, --tunnel-only sets up
# everything but HAProxy, and the existing proxy routes <domain> to the tunnel (see README).
# Re-running install is safe; it also replaces the tunnel key.
set -euo pipefail

RELAY_USER=bbrelay
RELAY_HOME=/var/lib/bbrelay
STATE=/etc/bb-selfhost-mtls.conf
SSHD_CONFIG=/etc/ssh/sshd_config
SSHD_BEGIN="# >>> bb-selfhost-mtls >>>"
SSHD_END="# <<< bb-selfhost-mtls <<<"
KEYS_ONLY_CONF=/etc/ssh/sshd_config.d/00-bb-selfhost-mtls-keys-only.conf
HAPROXY_CFG=/etc/haproxy/haproxy.cfg
HAPROXY_BACKUP=/etc/haproxy/haproxy.cfg.before-bb-selfhost-mtls
HAPROXY_MARK="# Managed by bb-selfhost-mtls setup-vps.sh; re-run it instead of editing."
FAIL2BAN_JAIL=/etc/fail2ban/jail.d/bb-selfhost-mtls-sshd.local

die() {
  echo "error: $*" >&2
  exit 1
}

step() {
  echo
  echo "==> $*"
}

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0" >&2
  exit 2
}

require_system() {
  [ "$(id -u)" -eq 0 ] || die "run as root"
  command -v apt-get >/dev/null || die "only Debian and Ubuntu are supported"
  [ -d /run/systemd/system ] || die "systemd is required"
}

# Prints listeners on a TCP port as "address process".
listeners() {
  ss -Hltnp "sport = :$1" | awk '{ print $4, $6 }'
}

# Ports 80 and 443 must be free or already held by this relay's HAProxy.
require_free_web_ports() {
  local port line
  for port in 80 443; do
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      if [[ "$line" == *'"haproxy"'* ]] && grep -qxF "$HAPROXY_MARK" "$HAPROXY_CFG" 2>/dev/null; then
        continue
      fi
      die "port $port is taken: $line. This script needs a VPS with free ports 80 and 443; see README, section on a VPS that already serves sites"
    done < <(listeners "$port")
  done
}

# HAProxy may be installed only with the stock config (no frontends) or with ours.
require_haproxy_unused() {
  [ -f "$HAPROXY_CFG" ] || return 0
  grep -qxF "$HAPROXY_MARK" "$HAPROXY_CFG" && return 0
  if grep -qE '^[[:space:]]*(frontend|listen)[[:space:]]' "$HAPROXY_CFG"; then
    die "HAProxy already serves something here ($HAPROXY_CFG); see README, section on a VPS that already serves sites"
  fi
}

require_openssh() {
  local version major minor
  version="$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
  read -r major minor <<<"${version:-0 0}"
  [ "$major" -gt 7 ] || { [ "$major" -eq 7 ] && [ "$minor" -ge 8 ]; } ||
    die "OpenSSH 7.8+ is required for PermitListen, found: $(ssh -V 2>&1)"
}

# Reloads a running sshd; a socket-activated sshd that is not running reads the config when it starts.
# apt-get update cannot wait for its lock, and a fresh server often runs its first automatic
# update right now: wait for it up to 5 minutes. Other errors stop at once.
apt_update() {
  local _
  for _ in $(seq 1 60); do
    if apt-get update -qq 2>"$WORK/apt.err"; then return 0; fi
    grep -q 'Could not get lock' "$WORK/apt.err" || break
    sleep 5
  done
  cat "$WORK/apt.err" >&2
  die "apt-get update failed"
}

reload_sshd() {
  systemctl try-reload-or-restart ssh
}

# Prints the effective sshd settings of a config file for one user.
effective_sshd() {
  sshd -T -f "$1" -C "user=$2,addr=127.0.0.1,host=localhost"
}

render_haproxy() {
  local domain="$1" port="$2" acme_port="$3"
  cat <<EOF
$HAPROXY_MARK
global
    chroot /var/lib/haproxy
    user haproxy
    group haproxy
    maxconn 4096

defaults
    timeout connect 4s
    timeout client 1d
    timeout server 1d
    timeout queue 2s

# Devices: TLS for $domain goes to the Mac as is. Nothing is decrypted here.
frontend tls
    mode tcp
    bind :443
    tcp-request inspect-delay 5s
    tcp-request content track-sc0 src table per_address
    tcp-request content track-sc1 int(1) table everyone
    tcp-request content reject if { sc0_conn_rate gt 30 } || { sc0_conn_cur gt 32 }
    tcp-request content reject if { sc1_conn_rate gt 60 } || { sc1_conn_cur gt 64 }
    tcp-request content accept if { req.ssl_hello_type 1 } { req.ssl_sni -i $domain }
    tcp-request content reject
    default_backend mac

# Port 80: Let's Encrypt checks for $domain go to the Mac, the rest moves to https.
frontend http
    mode http
    bind :80
    timeout client 10s
    timeout http-request 10s
    http-request deny deny_status 404 unless { hdr(host),field(1,:) -i $domain }
    acl acme path_beg /.well-known/acme-challenge/
    http-request redirect scheme https code 308 unless acme
    default_backend acme

# Connection rates per address and for everyone together.
backend per_address
    stick-table type ip size 32k expire 30s store conn_rate(10s),conn_cur

backend everyone
    stick-table type integer size 1 expire 30s store conn_rate(10s),conn_cur

backend mac
    mode tcp
    server tunnel 127.0.0.1:$port maxconn 64 maxqueue 8

backend acme
    mode http
    timeout server 30s
    server certbot 127.0.0.1:$acme_port
EOF
}

cmd_install() {
  local domain="" pubkey="" port=43480 keys_only=0 tunnel_only=0
  while [ $# -gt 0 ]; do
    case "$1" in
    --domain) domain="$(printf '%s' "${2:?--domain needs a value}" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --pubkey) pubkey="${2:?--pubkey needs a value}"; shift 2 ;;
    --port) port="${2:?--port needs a value}"; shift 2 ;;
    --ssh-keys-only) keys_only=1; shift ;;
    --tunnel-only) tunnel_only=1; shift ;;
    *) die "unknown option: $1" ;;
    esac
  done
  [ -n "$domain" ] && [ -n "$pubkey" ] || usage
  [[ "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || die "invalid domain: $domain"
  [[ "$pubkey" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9@._-]+)?$ ]] || die "not an ssh-ed25519 public key: $pubkey"
  [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1024 ] && [ "$port" -le 65534 ] || die "--port must be 1024-65534"
  local acme_port=$((port + 1))

  require_system
  require_openssh
  if [ "$tunnel_only" -eq 0 ]; then
    require_haproxy_unused
    require_free_web_ports
  fi
  if [ "$keys_only" -eq 1 ]; then
    local admin_keys=/root/.ssh/authorized_keys
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      admin_keys="$(getent passwd "$SUDO_USER" | cut -d: -f6)/.ssh/authorized_keys"
    fi
    grep -qE '^(ssh-|ecdsa-|sk-)' "$admin_keys" 2>/dev/null ||
      die "--ssh-keys-only refused: $admin_keys has no key, password logins are your only way in"
  fi

  step "Packages"
  apt_update
  local packages="fail2ban python3-systemd unattended-upgrades"
  [ "$tunnel_only" -eq 1 ] || packages="haproxy $packages"
  # shellcheck disable=SC2086
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq $packages >/dev/null

  step "Tunnel user $RELAY_USER"
  if ! id -u "$RELAY_USER" >/dev/null 2>&1; then
    useradd --system --user-group --create-home --home-dir "$RELAY_HOME" --shell /usr/sbin/nologin "$RELAY_USER"
  fi
  install -d -o "$RELAY_USER" -g "$RELAY_USER" -m 700 "$RELAY_HOME/.ssh"
  # restrict turns off shells, agent, X11 and all forwarding; the key gets back only two remote forwards.
  printf 'restrict,port-forwarding,permitlisten="127.0.0.1:%s",permitlisten="127.0.0.1:%s" %s\n' \
    "$port" "$acme_port" "$pubkey" >"$RELAY_HOME/.ssh/authorized_keys"
  chown "$RELAY_USER:$RELAY_USER" "$RELAY_HOME/.ssh/authorized_keys"
  chmod 600 "$RELAY_HOME/.ssh/authorized_keys"

  step "sshd"
  local candidate="$WORK/sshd_config"
  cp -p "$SSHD_CONFIG" "$candidate"
  sed -i "/^$SSHD_BEGIN\$/,/^$SSHD_END\$/d" "$candidate"
  # A Match block runs to the end of the file, so it goes last.
  cat >>"$candidate" <<EOF
$SSHD_BEGIN
Match User $RELAY_USER
    AuthenticationMethods publickey
    AllowTcpForwarding remote
    AllowStreamLocalForwarding no
    PermitListen 127.0.0.1:$port 127.0.0.1:$acme_port
    GatewayPorts no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    MaxSessions 0
    ClientAliveInterval 15
    ClientAliveCountMax 3
$SSHD_END
EOF
  # sshd -t needs its privilege separation directory, which socket-activated setups create late.
  install -d -m 755 /run/sshd
  sshd -t -f "$candidate"
  effective_sshd "$candidate" "$RELAY_USER" | grep -qFx "permitlisten 127.0.0.1:$port 127.0.0.1:$acme_port" ||
    die "sshd does not apply the tunnel rules to $RELAY_USER"
  diff <(effective_sshd "$SSHD_CONFIG" root) <(effective_sshd "$candidate" root) >/dev/null ||
    die "the tunnel rules would change sshd settings for root; check $SSHD_CONFIG"
  if ! cmp -s "$SSHD_CONFIG" "$candidate"; then
    cp -p "$SSHD_CONFIG" "$SSHD_CONFIG.before-bb-selfhost-mtls"
    cat "$candidate" >"$SSHD_CONFIG"
    if ! reload_sshd; then
      cat "$SSHD_CONFIG.before-bb-selfhost-mtls" >"$SSHD_CONFIG"
      reload_sshd || true
      die "sshd rejected the new config; restored the previous one"
    fi
  fi
  if [ "$keys_only" -eq 1 ]; then
    # 00- sorts first, and the first value sshd reads wins over cloud-init defaults.
    printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >"$KEYS_ONLY_CONF"
    local effective
    effective="$(effective_sshd "$SSHD_CONFIG" "${SUDO_USER:-root}" || true)"
    if ! grep -qx 'passwordauthentication no' <<<"$effective" ||
      ! grep -qx 'kbdinteractiveauthentication no' <<<"$effective"; then
      rm -f "$KEYS_ONLY_CONF"
      die "sshd would still accept passwords: $SSHD_CONFIG does not include sshd_config.d first or sets them earlier. Nothing changed for logins"
    fi
    reload_sshd
  fi

  step "fail2ban for SSH"
  # Debian 12 logs only to journald, so the sshd jail reads it through systemd.
  printf '[sshd]\nenabled = true\nbackend = systemd\n' >"$FAIL2BAN_JAIL"
  systemctl enable fail2ban >/dev/null 2>&1
  systemctl restart fail2ban

  step "Automatic security updates"
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
    >/etc/apt/apt.conf.d/20auto-upgrades

  printf 'DOMAIN=%s\nPORT=%s\n' "$domain" "$port" >"$STATE"
  if [ "$tunnel_only" -eq 1 ]; then
    echo
    echo "Tunnel user is ready. In the proxy on this VPS send TLS for $domain (by SNI, without decrypting)"
    echo "to 127.0.0.1:$port and http://$domain/.well-known/acme-challenge/ to 127.0.0.1:$acme_port; see README."
    return 0
  fi

  step "HAProxy on 80 and 443"
  render_haproxy "$domain" "$port" "$acme_port" >"$WORK/haproxy.cfg"
  haproxy -c -q -f "$WORK/haproxy.cfg"
  if [ -f "$HAPROXY_CFG" ] && [ ! -f "$HAPROXY_BACKUP" ] && ! grep -qxF "$HAPROXY_MARK" "$HAPROXY_CFG"; then
    cp -p "$HAPROXY_CFG" "$HAPROXY_BACKUP"
  fi
  install -m 644 "$WORK/haproxy.cfg" "$HAPROXY_CFG"
  systemctl enable haproxy >/dev/null 2>&1
  systemctl reload-or-restart haproxy

  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -n "$(listeners 443)" ] && [ -n "$(listeners 80)" ] && break
    sleep 1
  done
  [ -n "$(listeners 443)" ] && [ -n "$(listeners 80)" ] || die "HAProxy does not listen on 80 and 443: journalctl -u haproxy"

  if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
    step "ufw"
    ufw allow 80/tcp
    ufw allow 443/tcp
  fi

  echo
  echo "VPS is ready for $domain. On the Mac: ./setup-mac.sh install --domain $domain --vps $RELAY_USER@<this VPS> --port $port"
  if [ "$keys_only" -eq 1 ]; then
    echo "Password logins are off. Keep this session open until a new SSH login with your key works."
  fi
}

cmd_status() {
  require_system
  [ -f "$STATE" ] || die "not installed: no $STATE"
  local domain port unit
  domain="$(sed -n 's/^DOMAIN=//p' "$STATE")"
  port="$(sed -n 's/^PORT=//p' "$STATE")"
  echo "domain $domain, tunnel ports $port and $((port + 1))"
  for unit in haproxy ssh fail2ban; do
    printf '%-10s %s\n' "$unit" "$(systemctl is-active "$unit" 2>/dev/null || true)"
  done
  if grep -qxF "$HAPROXY_MARK" "$HAPROXY_CFG" 2>/dev/null; then
    haproxy -c -q -f "$HAPROXY_CFG" && echo "haproxy config valid"
  fi
  if [ -n "$(listeners "$port")" ]; then
    echo "tunnel: the Mac is connected"
  else
    echo "tunnel: the Mac is not connected"
  fi
}

cmd_uninstall() {
  require_system
  step "sshd"
  if grep -qxF "$SSHD_BEGIN" "$SSHD_CONFIG"; then
    cp -p "$SSHD_CONFIG" "$SSHD_CONFIG.before-bb-selfhost-mtls-uninstall"
    sed -i "/^$SSHD_BEGIN\$/,/^$SSHD_END\$/d" "$SSHD_CONFIG"
    sshd -t
    reload_sshd
  fi
  step "Tunnel user"
  if id -u "$RELAY_USER" >/dev/null 2>&1; then
    # userdel refuses while the tunnel's sessions still run: close them and wait.
    local signal
    for signal in TERM TERM TERM TERM KILL KILL KILL KILL; do
      pgrep -u "$RELAY_USER" >/dev/null || break
      pkill "-$signal" -u "$RELAY_USER" || true
      sleep 0.5
    done
    userdel -r "$RELAY_USER" 2>/dev/null || userdel "$RELAY_USER"
  fi
  step "HAProxy"
  if grep -qxF "$HAPROXY_MARK" "$HAPROXY_CFG" 2>/dev/null; then
    systemctl disable --now haproxy >/dev/null 2>&1 || true
    if [ -f "$HAPROXY_BACKUP" ]; then
      mv "$HAPROXY_BACKUP" "$HAPROXY_CFG"
    else
      rm -f "$HAPROXY_CFG"
    fi
  fi
  rm -f "$STATE"
  echo
  echo "Relay removed. Kept: fail2ban, automatic updates and $KEYS_ONLY_CONF if present; ufw rules for 80 and 443 if added."
}

main() {
  local command="${1:-}"
  shift || true
  case "$command" in
  install)
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    cmd_install "$@"
    ;;
  status) cmd_status ;;
  uninstall) cmd_uninstall ;;
  *) usage ;;
  esac
}

main "$@"
