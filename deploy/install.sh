#!/usr/bin/env bash
#
# MTProto Proxy — one-line installer & updater for Linux (Ubuntu/Debian)
#
# Usage (fresh install or update):
#   curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | sudo bash
#
# Optional environment:
#   DATAPLANE_SAFETY=true  # safe + PIE; default false uses fast + PIE
#   ENABLE_TCPMSS=true  # optional legacy fallback: force tiny MSS ClientHello fragmentation
#   ENABLE_SYNFIX=true   # install inbound SYN pacing rules for filtered routes
#   ENABLE_ZAPRET2=true|false  # optional host service, off on fresh installs
#   SYNFIX_RATE=30/minute
#   SYNFIX_BURST=1
#   SYNFIX_ACTION=drop   # drop (default), reject (tcp-reset), or icmp-host-unreachable
#
# The script is idempotent:
#   - On first run: installs Zig, builds proxy, generates config, sets up systemd + DPI bypass.
#   - On subsequent runs: rebuilds from latest source, replaces binary, preserves config.toml.
#
# What it does:
#   1. Installs Zig 0.17.1 (if not present)
#   2. Clones and builds the proxy from latest source
#   3. Generates a random user secret (only on first install)
#   4. Creates a systemd service
#   5. Opens configured proxy port in ufw (if active)
#   6. Optionally applies TCPMSS clamping (legacy DPI bypass fallback)
#   7. Optionally installs inbound SYN pacing for Android/Desktop handshake stability
#   8. Installs IPv6 address hopping script + cron job (optional, requires CF_TOKEN + CF_ZONE + IPV6_PREFIX)
#   9. Installs masking self-healing monitor (Caddy + timer watchdog)
#   10. Prints the ready-to-use tg:// link

set -euo pipefail

ZIG_VERSION="0.17.1"
INSTALL_DIR="/opt/mtproto-proxy"
REPO_URL="https://github.com/XXcipherX/mtproto.zig.git"
SERVICE_NAME="mtproto-proxy"
SERVICE_FILE="/etc/systemd/system/mtproto-proxy.service"
FORCE_SERVICE_UPDATE="${FORCE_SERVICE_UPDATE:-0}"
DATAPLANE_SAFETY="${DATAPLANE_SAFETY:-false}"
ENABLE_TCPMSS="${ENABLE_TCPMSS:-false}"
ENABLE_SYNFIX="${ENABLE_SYNFIX:-false}"
SYNFIX_RATE="${SYNFIX_RATE:-30/minute}"
SYNFIX_BURST="${SYNFIX_BURST:-1}"
SYNFIX_ACTION="${SYNFIX_ACTION:-drop}"
TCPMSS_OK=false
IS_UPDATE=false
[[ -f "$INSTALL_DIR/mtproto-proxy" ]] && IS_UPDATE=true

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

info()  { echo -e "${CYAN}▸${RESET} $*"; }
ok()    { echo -e "${GREEN}✓${RESET} $*"; }
warn()  { echo -e "${RED}⚠${RESET} $*"; }
fail()  { echo -e "${RED}✗${RESET} $*" >&2; exit 1; }

is_true() {
    case "${1,,}" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

# Publish a complete private file without opening the live path for writing.
write_private_file() {
    local destination="$1" owner="$2" mode="$3" temporary
    temporary="$(mktemp "${destination}.XXXXXX")" || return 1
    if cat > "$temporary" && chown "$owner" "$temporary" && chmod "$mode" "$temporary" &&
        mv -fT -- "$temporary" "$destination"; then
        return 0
    fi
    rm -f -- "$temporary"
    return 1
}

secure_runtime_files() {
    if [[ -f "$INSTALL_DIR/config.toml" ]]; then
        chown mtproto:mtproto "$INSTALL_DIR/config.toml"
        chmod 0640 "$INSTALL_DIR/config.toml"
    fi

    # env.sh is sourced only by the root-owned IPv6-hop cron job and can contain
    # Cloudflare credentials. Never hand it to the unprivileged proxy process.
    if [[ -f "$INSTALL_DIR/env.sh" ]]; then
        chown root:root "$INSTALL_DIR/env.sh"
        chmod 0600 "$INSTALL_DIR/env.sh"
    fi
}

# Keep the last boot snapshot intact if dumping the live rules fails.
save_iptables_snapshot() {
    local command="$1" destination="$2" temporary
    mkdir -p /etc/iptables || return 1
    temporary="$(mktemp "${destination}.XXXXXX")" || return 1
    if "$command" > "$temporary" && [[ -s "$temporary" ]] && mv -f -- "$temporary" "$destination"; then
        return 0
    fi
    rm -f -- "$temporary"
    warn "Could not save $destination; previous snapshot preserved"
    return 1
}

enable_netfilter_persistent() {
    local attempt output=""
    for attempt in {1..10}; do
        if systemctl is-enabled --quiet netfilter-persistent.service 2>/dev/null; then
            return 0
        fi
        if output="$(systemctl enable netfilter-persistent.service 2>&1)"; then
            return 0
        fi
        if [[ "$attempt" -lt 10 ]]; then
            sleep 1
        fi
    done
    [[ -z "$output" ]] || printf '%s\n' "$output" >&2
    fail "Cannot enable firewall restoration; verify netfilter-persistent and systemd"
}

save_ipv4_iptables() {
    save_iptables_snapshot iptables-save /etc/iptables/rules.v4 ||
        fail "IPv4 firewall rules are active but could not be persisted"
    enable_netfilter_persistent
}

save_ipv6_iptables() {
    save_iptables_snapshot ip6tables-save /etc/iptables/rules.v6 ||
        warn "IPv6 rules were not persisted (IPv6 may be unavailable)"
    enable_netfilter_persistent
}

is_tunnel_service_unit() {
    local unit_path="$1"
    [[ -f "$unit_path" ]] || return 1
    grep -Eq 'setup_netns\.sh|ip[[:space:]]+netns[[:space:]]+exec|AmneziaWG[[:space:]]+Tunnel' "$unit_path"
}

get_server_port() {
    local cfg="$1"
    awk '
        BEGIN { in_server = 0 }
        /^[[:space:]]*\[server\][[:space:]]*$/ { in_server = 1; next }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { in_server = 0; next }
        in_server {
            line = $0
            sub(/#.*/, "", line)
            if (line ~ /^[[:space:]]*port[[:space:]]*=/) {
                split(line, parts, "=")
                value = parts[2]
                gsub(/[^0-9]/, "", value)
                if (value != "") {
                    print value
                    exit
                }
            }
        }
    ' "$cfg" 2>/dev/null
}

get_config_value() {
    local cfg="$1"
    local section="$2"
    local key="$3"
    local default_value="${4:-}"

    [[ -f "$cfg" ]] || { printf '%s\n' "$default_value"; return; }

    awk -v want_section="$section" -v want_key="$key" -v fallback="$default_value" '
        BEGIN { in_section = 0; value = "" }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            header = $0
            gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", header)
            in_section = (header == want_section)
            next
        }
        in_section {
            line = $0
            sub(/#.*/, "", line)
            if (line ~ "^[[:space:]]*" want_key "[[:space:]]*=") {
                split(line, parts, "=")
                value = parts[2]
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
                gsub(/^"|"$/, "", value)
            }
        }
        END { print value == "" ? fallback : value }
    ' "$cfg" 2>/dev/null
}

get_first_user_secret() {
    local cfg="$1"
    [[ -f "$cfg" ]] || return 0

    awk '
        BEGIN { in_users = 0 }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            header = $0
            gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", header)
            in_users = (header == "access.users")
            next
        }
        in_users {
            line = $0
            sub(/[;#].*/, "", line)
            if (line !~ /=/) next
            sub(/^[^=]*=/, "", line)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
            gsub(/^"|"$/, "", line)
            if (length(line) == 32 && line !~ /[^0-9A-Fa-f]/) {
                print tolower(line)
                exit
            }
        }
    ' "$cfg" 2>/dev/null
}

# ── Check root ──────────────────────────────────────────────
[[ $EUID -eq 0 ]] || fail "Run as root: sudo bash install.sh"
if [[ -v ENABLE_ZAPRET2 && "$ENABLE_ZAPRET2" != true && "$ENABLE_ZAPRET2" != false ]]; then
    fail "ENABLE_ZAPRET2 must be true or false"
fi
if [[ "${ENABLE_ZAPRET2:-}" == true && "$FORCE_SERVICE_UPDATE" != 1 ]] && is_tunnel_service_unit "$SERVICE_FILE"; then
    fail "zapret2 requires a host-network proxy and cannot be used with the AmneziaWG tunnel"
fi

# ── Packages & Dependencies ──────────────────────────────────
# NOTE: All apt-get calls use < /dev/null to prevent dpkg hooks from
# consuming stdin when this script is run via 'curl | bash'.
apt-get update -qq < /dev/null || true
DEBIAN_FRONTEND=noninteractive apt-get install -y iptables iptables-persistent netfilter-persistent util-linux xxd git curl jq openssl python3 tar xz-utils < /dev/null >/dev/null 2>&1 || true

# ── Install Zig ─────────────────────────────────────────────
if command -v zig &>/dev/null && zig version 2>/dev/null | grep -q "$ZIG_VERSION"; then
    ok "Zig $ZIG_VERSION already installed"
else
    info "Installing Zig $ZIG_VERSION..."
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64)  ZIG_ARCH="x86_64" ;;
        aarch64) ZIG_ARCH="aarch64" ;;
        *)       fail "Unsupported architecture: $ARCH" ;;
    esac

    ZIG_TAR="zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz"
    ZIG_URL="https://ziglang.org/download/${ZIG_VERSION}/${ZIG_TAR}"

    cd /tmp
    curl -sSfL -o "$ZIG_TAR" "$ZIG_URL"
    tar xf "$ZIG_TAR"
    rm -rf /usr/local/zig
    mv "zig-${ZIG_ARCH}-linux-${ZIG_VERSION}" /usr/local/zig
    ln -sf /usr/local/zig/zig /usr/local/bin/zig
    rm -f "$ZIG_TAR"
    ok "Zig $ZIG_VERSION installed to /usr/local/zig"
fi

# ── Clone & build ───────────────────────────────────────────
info "Building mtproto-proxy..."
TMPBUILD=$(mktemp -d)
git clone --depth 1 "$REPO_URL" "$TMPBUILD"
cd "$TMPBUILD"
zig build -Doptimize=fast -Ddataplane_safety="$DATAPLANE_SAFETY" -Dcpu=native
ok "Build complete"

# ── Install binary ──────────────────────────────────────────
info "Installing to $INSTALL_DIR..."
# Normalize existing installs too: the mtproto services need directory traversal
# and executable access even when the caller inherited umask 077.
install -d -o root -g root -m 0755 "$INSTALL_DIR"
if systemctl is-active --quiet "$SERVICE_NAME"; then
    systemctl stop "$SERVICE_NAME"
fi
install -o root -g root -m 0755 zig-out/bin/mtproto-proxy "$INSTALL_DIR/mtproto-proxy"

# Keep helper scripts locally for future maintenance/update operations
cp "$TMPBUILD/deploy"/*.sh "$INSTALL_DIR/"
cp "$TMPBUILD/deploy/capture_template.py" "$INSTALL_DIR/"
cp "$TMPBUILD/deploy/web_probe.py" "$INSTALL_DIR/"
install -o root -g root -m 0755 "$TMPBUILD/deploy/setup_zapret2.py" "$INSTALL_DIR/setup_zapret2.py"
mkdir -p "$INSTALL_DIR/monitor/static"
cp "$TMPBUILD/deploy/monitor/install.sh" "$INSTALL_DIR/monitor/"
cp "$TMPBUILD/deploy/monitor/server.py" "$INSTALL_DIR/monitor/"
cp -R "$TMPBUILD/deploy/monitor/static/." "$INSTALL_DIR/monitor/static/"
chmod +x "$INSTALL_DIR"/*.sh
chmod +x "$INSTALL_DIR/monitor/install.sh"

# Create the service account before publishing a config owned by it.
if ! id -u mtproto &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin mtproto
    ok "Created system user 'mtproto'"
fi

# ── Generate config (if not exists) ─────────────────────────
if [[ ! -f "$INSTALL_DIR/config.toml" ]]; then
    SECRET=$(openssl rand -hex 16)
    # ee-secret format: ee + hex(user_secret) + hex(tls_domain)
    TLS_DOMAIN="${MASK_DOMAIN:-${DNS_NAME:-}}"
    if [[ -z "$TLS_DOMAIN" ]]; then
        # Read domain from terminal (stdin is busy with curl pipe, so use /dev/tty)
        echo ""
        echo -e "${BOLD}${CYAN}  Enter your self-domain masking domain${RESET} ${DIM}(DNS A record must point to this VPS)${RESET}"
        echo -ne "  ${CYAN}▸${RESET} Domain: "
        read -r USER_DOMAIN < /dev/tty || true
        TLS_DOMAIN="${USER_DOMAIN:-}"
    fi
    if [[ -z "$TLS_DOMAIN" ]]; then
        fail "Self-domain masking requires a domain. Re-run with MASK_DOMAIN=proxy.example.com or enter a domain at the prompt."
    fi
    [[ "$TLS_DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || fail "Invalid masking domain: ${TLS_DOMAIN}"

    write_private_file "$INSTALL_DIR/config.toml" mtproto:mtproto 0640 << EOF
[server]
port = 443
max_connections = 512
idle_timeout_sec = 120
handshake_timeout_sec = 15
public_ip = "$TLS_DOMAIN"

[censorship]
tls_domain = "$TLS_DOMAIN"
mask = true
fast_mode = true
mask_port = 8443

[access.users]
user = "$SECRET"
EOF
    ok "Generated config with new secret"
else
    ok "Config already exists, keeping it"
    SECRET="$(get_first_user_secret "$INSTALL_DIR/config.toml")"
    TLS_DOMAIN="${MASK_DOMAIN:-$(get_config_value "$INSTALL_DIR/config.toml" "censorship" "tls_domain" "wb.ru")}"
fi

secure_runtime_files

# ── Install systemd service ─────────────────────────────────
if [[ "$FORCE_SERVICE_UPDATE" == "1" ]]; then
    warn "FORCE_SERVICE_UPDATE=1: replacing ${SERVICE_FILE}"
    cp "$TMPBUILD/deploy/mtproto-proxy.service" "$SERVICE_FILE"
elif is_tunnel_service_unit "$SERVICE_FILE"; then
    warn "Detected tunnel-aware service unit; preserving existing ${SERVICE_FILE}"
    warn "Run with FORCE_SERVICE_UPDATE=1 if you intentionally want to overwrite it"
else
    cp "$TMPBUILD/deploy/mtproto-proxy.service" "$SERVICE_FILE"
fi
systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
# NOTE: Do NOT start the proxy here. Config will be modified by
# setup_masking.sh below. The proxy is started once at the end.
ok "Systemd service ready"

# ── Firewall & DPI bypass ───────────────────────────────────
PORT="$(get_server_port "$INSTALL_DIR/config.toml")"
PORT="${PORT:-443}"

if command -v ufw &>/dev/null && ufw status | grep -q "active"; then
    ufw allow "$PORT"/tcp >/dev/null 2>&1
    ok "Opened port $PORT in ufw"
fi

# TCPMSS clamping is a legacy fallback. With PQ-capable Caddy masking it is
# disabled by default because tiny MSS can hurt media throughput. Both legacy
# and current spellings are removed before reapplying so upgrades cannot leave
# the old loopback-inclusive rule behind.
if command -v iptables &>/dev/null; then
    TCPMSS_V4_REMOVED=false
    while iptables -w 10 -t mangle -D OUTPUT -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
        TCPMSS_V4_REMOVED=true
    done
    while iptables -w 10 -t mangle -D OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
        TCPMSS_V4_REMOVED=true
    done
    if is_true "$ENABLE_TCPMSS"; then
        iptables -w 10 -t mangle -A OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88
        iptables -w 10 -t mangle -C OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88
        TCPMSS_OK=true
        ok "TCPMSS=88 clamping applied to external IPv4 traffic (loopback excluded)"
    elif $TCPMSS_V4_REMOVED; then
        ok "Removed legacy IPv4 TCPMSS=88 clamping"
    else
        info "Skipping TCPMSS=88 clamping (set ENABLE_TCPMSS=true for legacy fallback)"
    fi
    save_ipv4_iptables
else
    echo -e "${RED}⚠${RESET} iptables not found — IPv4 TCPMSS cleanup skipped"
fi

if command -v ip6tables &>/dev/null; then
    TCPMSS_V6_REMOVED=false
    while ip6tables -w 10 -t mangle -D OUTPUT -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
        TCPMSS_V6_REMOVED=true
    done
    while ip6tables -w 10 -t mangle -D OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
        TCPMSS_V6_REMOVED=true
    done
    if is_true "$ENABLE_TCPMSS"; then
        if ip6tables -w 10 -t mangle -A OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; then
            ip6tables -w 10 -t mangle -C OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88
            TCPMSS_OK=true
            ok "TCPMSS=88 clamping applied to external IPv6 traffic (loopback excluded)"
        else
            info "IPv6 TCPMSS skipped (IPv6 may be disabled)"
        fi
    elif $TCPMSS_V6_REMOVED; then
        ok "Removed legacy IPv6 TCPMSS=88 clamping"
    else
        info "Skipping IPv6 TCPMSS=88 clamping"
    fi
    save_ipv6_iptables
fi

# ── IPv6 Hopping (Cloudflare API) ───────────────────────────
if [[ -n "${CF_TOKEN:-}" && -n "${CF_ZONE:-}" ]]; then
    info "Setting up IPv6 auto-hopping..."
    DNS_NAME="${DNS_NAME:-$TLS_DOMAIN}"
    if [[ -z "${IPV6_PREFIX:-}" ]]; then
        warn "Skipping IPv6 hopping setup: set IPV6_PREFIX=<your /64 prefix, e.g. 2001:db8:1234:5678> together with CF_TOKEN/CF_ZONE"
    else
        cp "$TMPBUILD/deploy/ipv6-hop.sh" "$INSTALL_DIR/"
        chmod +x "$INSTALL_DIR/ipv6-hop.sh"

        # Save credentials and routing settings securely for cron/systemd contexts.
        write_private_file "$INSTALL_DIR/env.sh" root:root 0600 << EOF
export CF_TOKEN="${CF_TOKEN}"
export CF_ZONE="${CF_ZONE}"
export DNS_NAME="${DNS_NAME}"
export IPV6_PREFIX="${IPV6_PREFIX}"
export IPV6_INTERFACE="${IPV6_INTERFACE:-eth0}"
EOF

        # Set up cron job (every 5 minutes)
        cat > /etc/cron.d/mtproto-ipv6 << EOF
*/5 * * * * root $INSTALL_DIR/ipv6-hop.sh >> /var/log/mtproto-ipv6-hop.log 2>&1
EOF
        chmod 644 /etc/cron.d/mtproto-ipv6
        # Run the first hop immediately to ensure it works
        $INSTALL_DIR/ipv6-hop.sh >/dev/null 2>&1 || true
        ok "IPv6 auto-hopping configured for ${DNS_NAME} via Cloudflare"
    fi
else
    info "Skipping IPv6 hopping setup (CF_TOKEN and CF_ZONE not set)"
fi

# ── Self-domain masking and SYN pacing ─────────────────────
# These are optional hardening steps — failures must NOT prevent
# the final banner from being displayed.

MASKING_OK=false
SYNFIX_OK=false

info "Setting up Self-domain Caddy Masking (zero-RTT)..."
if MASK_DOMAIN="$TLS_DOMAIN" bash "$TMPBUILD/deploy/setup_masking.sh" "$TLS_DOMAIN" < /dev/null; then
    MASKING_OK=true
else
    warn "Masking setup failed (non-critical, proxy still works). Check DNS A record, TCP/80, and run: sudo env MASK_DOMAIN=${TLS_DOMAIN} bash ${INSTALL_DIR}/setup_masking.sh"
fi

if is_true "$ENABLE_SYNFIX"; then
    info "Setting up inbound SYN pacing..."
    if PORT="$PORT" SYNFIX_RATE="$SYNFIX_RATE" SYNFIX_BURST="$SYNFIX_BURST" SYNFIX_ACTION="$SYNFIX_ACTION" bash "$TMPBUILD/deploy/setup_synfix.sh" < /dev/null 2>&1; then
        SYNFIX_OK=true
    else
        warn "SYN pacing setup failed (non-critical, proxy still works)"
    fi
else
    info "Skipping inbound SYN pacing (set ENABLE_SYNFIX=true to install)"
fi

# setup_masking.sh rewrites config.toml via awk+mv as root. Restore only the
# service config's intended ownership without exposing optional credentials.
secure_runtime_files

# Restart the proxy with the updated masking configuration.
if systemctl restart "$SERVICE_NAME"; then
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        ok "Proxy restarted"
    else
        fail "Proxy restart finished but service is not active. Check: journalctl -u $SERVICE_NAME --no-pager -n 50"
    fi
else
    fail "Proxy failed to restart. Check: journalctl -u $SERVICE_NAME --no-pager -n 50"
fi

# An existing WEB deployment is a separate process using the same binary. Restart
# it after replacing that binary so source updates cannot leave the old relay mapped.
if systemctl list-unit-files --type=service --no-legend 2>/dev/null | grep -q '^mtproto-web-relay\.service[[:space:]]'; then
    if systemctl restart mtproto-web-relay.service && systemctl is-active --quiet mtproto-web-relay.service; then
        ok "WEB relay restarted"
    else
        warn "WEB relay restart failed; check: journalctl -u mtproto-web-relay --no-pager -n 50"
    fi
fi

if [[ -x "$INSTALL_DIR/setup_mask_monitor.sh" ]]; then
    info "Applying masking monitor setup..."
    if bash "$INSTALL_DIR/setup_mask_monitor.sh" --quiet; then
        ok "Masking monitor setup applied"
    else
        warn "Masking monitor setup failed"
    fi
fi

if systemctl list-unit-files --type=service --no-legend 2>/dev/null | grep -q '^proxy-monitor\.service[[:space:]]'; then
    if systemctl is-active --quiet proxy-monitor; then
        info "Restarting optional proxy monitor..."
        if systemctl restart proxy-monitor; then
            ok "Optional proxy monitor restarted"
        else
            warn "Optional proxy monitor failed to restart"
        fi
    else
        info "Optional proxy monitor files updated on disk"
    fi
fi

# Validate masking configuration after restart
MASK_PORT="$(awk '
    BEGIN { in_censorship = 0 }
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
        in_censorship = ($0 ~ /^[[:space:]]*\[censorship\][[:space:]]*$/)
        next
    }
    in_censorship && /^[[:space:]]*mask_port[[:space:]]*=/ {
        line = $0
        sub(/#.*/, "", line)
        split(line, parts, "=")
        value = parts[2]
        gsub(/[[:space:]]/, "", value)
        print value
    }
' "$INSTALL_DIR/config.toml" | tail -1)" || true

if [[ -n "${MASK_PORT:-}" ]]; then
    MASK_TLS_DOMAIN="$(get_config_value "$INSTALL_DIR/config.toml" "censorship" "tls_domain" "$TLS_DOMAIN")"
    if curl -sk --max-time 5 --resolve "${MASK_TLS_DOMAIN}:${MASK_PORT}:127.0.0.1" "https://${MASK_TLS_DOMAIN}:${MASK_PORT}/" >/dev/null 2>&1; then
        ok "Masking validation passed (${MASK_TLS_DOMAIN} via 127.0.0.1:${MASK_PORT} responds over TLS)"
    else
        warn "Masking validation failed: ${MASK_TLS_DOMAIN} via 127.0.0.1:${MASK_PORT} is not responding"
    fi
fi

if systemctl is-active --quiet mtproto-mask-health.timer; then
    ok "Masking health monitor timer is active"
else
    warn "Masking health monitor timer is not active"
fi

# ── Cleanup ─────────────────────────────────────────────────
cd "$INSTALL_DIR"
rm -rf "$TMPBUILD"

# ── Print connection info ───────────────────────────────────
# This section MUST always run, so disable errexit for safety
set +e

PUBLIC_IP="$(get_config_value "$INSTALL_DIR/config.toml" "server" "public_ip" "")"
PUBLIC_IP="${PUBLIC_IP:-$(curl -4 -s --max-time 5 https://ifconfig.me 2>/dev/null || echo "<SERVER_IP>")}"
PORT="$(get_server_port "$INSTALL_DIR/config.toml")"
PORT="${PORT:-443}"
TLS_DOMAIN="$(get_config_value "$INSTALL_DIR/config.toml" "censorship" "tls_domain" "$TLS_DOMAIN")"
WEB_ENABLED="$(get_config_value "$INSTALL_DIR/config.toml" "web" "enabled" "false")"
WEB_DOMAIN="$(get_config_value "$INSTALL_DIR/config.toml" "web" "domain" "")"
WEB_BASE_PATH="$(get_config_value "$INSTALL_DIR/config.toml" "web" "base_path" "")"
WEB_ONLY="$(get_config_value "$INSTALL_DIR/config.toml" "web" "only" "false")"

# shellcheck source=deploy/web_link.sh
source "$INSTALL_DIR/web_link.sh"

# Build ee-secret: ee + hex(secret) + hex(tls_domain)
DOMAIN_HEX=$(echo -n "$TLS_DOMAIN" | xxd -p | tr -d '\n')
if [[ -n "$SECRET" ]]; then
    EE_SECRET="ee${SECRET}${DOMAIN_HEX}"
else
    EE_SECRET=""
fi

echo ""
echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"
if $IS_UPDATE; then
echo -e "${BOLD}  MTProto Proxy updated successfully!${RESET}"
else
echo -e "${BOLD}  MTProto Proxy installed successfully!${RESET}"
fi
echo -e "${CYAN}══════════════════════════════════════════════════${RESET}"
echo ""
echo -e "  ${DIM}Status:${RESET}  systemctl status $SERVICE_NAME"
echo -e "  ${DIM}Logs:${RESET}    journalctl -u $SERVICE_NAME -f"
echo -e "  ${DIM}Config:${RESET}  $INSTALL_DIR/config.toml"
echo -e "  ${DIM}Monitor:${RESET} systemctl status mtproto-mask-health.timer"
echo -e "  ${DIM}Mon logs:${RESET} journalctl -t mtproto-mask-health -n 50"
echo ""
if [[ -n "$EE_SECRET" ]]; then
if ! is_true "$WEB_ONLY"; then
echo -e "  ${BOLD}Connection link:${RESET}"
echo -e "  ${CYAN}tg://proxy?server=${PUBLIC_IP}&port=${PORT}&secret=${GREEN}${EE_SECRET}${RESET}"
echo ""
echo -e "  ${DIM}t.me/proxy?server=${PUBLIC_IP}&port=${PORT}&secret=${EE_SECRET}${RESET}"
fi
if is_true "$WEB_ENABLED" && [[ -n "$WEB_DOMAIN" ]]; then
WEB_LINK_ADDRESS="$(web_proxy_link_address "$WEB_DOMAIN" "$WEB_BASE_PATH")"
WEB_LINK_SECRET="$(web_proxy_link_secret "dd${SECRET}" "$WEB_BASE_PATH")"
echo ""
echo -e "  ${BOLD}WEB connection link:${RESET}"
echo -e "  ${CYAN}tg://webproxy?server=${WEB_LINK_ADDRESS}&secret=${GREEN}${WEB_LINK_SECRET}${RESET}"
echo -e "  ${DIM}t.me/webproxy?server=${WEB_LINK_ADDRESS}&secret=${WEB_LINK_SECRET}${RESET}"
fi
else
echo -e "  ${RED}Unable to build link:${RESET} no valid 32-hex secret found in [access.users]"
fi
echo ""
echo -e "  ${BOLD}DPI Bypass:${RESET}"
echo -e "  ${GREEN}✓${RESET} Anti-Replay Cache (ТСПУ Revisor protection)"
if $TCPMSS_OK; then
echo -e "  ${GREEN}✓${RESET} TCPMSS=88 (legacy ClientHello fragmentation fallback)"
else
echo -e "  ${DIM}○ TCPMSS=88 (disabled by default; set ENABLE_TCPMSS=true for legacy fallback)${RESET}"
fi
if $SYNFIX_OK; then
echo -e "  ${GREEN}✓${RESET} Inbound SYN pacing (${SYNFIX_RATE}, burst ${SYNFIX_BURST}, ${SYNFIX_ACTION})"
elif is_true "$ENABLE_SYNFIX"; then
echo -e "  ${RED}✗${RESET} Inbound SYN pacing (setup failed)"
else
echo -e "  ${DIM}○ Inbound SYN pacing (optional; set ENABLE_SYNFIX=true)${RESET}"
fi
if $MASKING_OK; then
echo -e "  ${GREEN}✓${RESET} Self-domain Caddy Masking (PQ 404 backend)"
else
echo -e "  ${RED}✗${RESET} Self-domain Caddy Masking (setup failed)"
fi
if is_true "$(get_config_value "$INSTALL_DIR/config.toml" "censorship" "desync" "false")"; then
echo -e "  ${GREEN}✓${RESET} Split-TLS (1-byte TLS Record chunking)"
else
echo -e "  ${DIM}○ Split-TLS (disabled; set [censorship].desync=true to enable)${RESET}"
fi
if [[ -f /etc/cron.d/mtproto-ipv6 ]]; then
echo -e "  ${GREEN}✓${RESET} IPv6 auto-hopping every 5 min"
else
echo -e "  ${DIM}○ IPv6 auto-hopping (set CF_TOKEN + CF_ZONE + IPV6_PREFIX to enable)${RESET}"
fi
echo ""

python3 -I "$INSTALL_DIR/setup_zapret2.py" < /dev/null \
    || fail "Proxy started, but optional zapret2 setup failed"
