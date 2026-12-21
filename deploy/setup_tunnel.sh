#!/usr/bin/env bash
#
# MTProto Proxy — AmneziaWG tunnel setup for blocked regions
#
# Runs the proxy inside an isolated network namespace with AmneziaWG,
# so Telegram DCs become reachable while the host keeps normal connectivity.
#
# Usage (on server):
#   bash setup_tunnel.sh /path/to/awg-client.conf [direct|preserve|middleproxy]
#
# Usage (via Makefile from workstation):
#   make deploy-tunnel SERVER=<ip> AWG_CONF=awg.conf [TUNNEL_MODE=direct|preserve|middleproxy]
#
# Prerequisites:
#   - mtproto-proxy already installed via install.sh or make deploy
#   - AmneziaWG client config file (.conf) from your VPN provider / AmneziaVPN app
#
# What it does:
#   1. Installs amneziawg-tools (DKMS kernel module + userspace tools)
#   2. Creates a network namespace "tg_proxy_ns"
#   3. Brings up AmneziaWG ONLY inside the namespace (host network untouched)
#   4. Sets up DNAT so incoming :443 traffic is forwarded into the namespace
#   5. Adds policy routing so response packets go back to clients (not into tunnel)
#   6. Patches the systemd service to run the proxy inside the namespace
#   7. Applies selected tunnel mode for use_middle_proxy (direct/preserve/middleproxy)
#   8. Adjusts local Caddy masking for netns mode + enables masking monitor
#   9. Restarts the proxy
#  10. Refreshes an enabled WEB relay/Caddy route for the tunnel addresses
#
# Architecture:
#
#   Client ──→ 195.x.x.x:443 ──→ [iptables DNAT] ──→ 10.200.200.2:443
#                 (host)              (host)              (tg_proxy_ns)
#                                                             │
#                                                        mtproto-proxy
#                                                             │
#                                                       awg0 (tunnel)
#                                                             │
#                                                     Telegram DC servers
#

set -euo pipefail

INSTALL_DIR="/opt/mtproto-proxy"
NS_NAME="tg_proxy_ns"
AWG_CONF_DIR="/etc/amnezia/amneziawg"
NETNS_SCRIPT="/usr/local/bin/setup_netns.sh"
SERVICE_FILE="/etc/systemd/system/mtproto-proxy.service"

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

if [[ -v ENABLE_ZAPRET2 && "$ENABLE_ZAPRET2" != true && "$ENABLE_ZAPRET2" != false ]]; then
    fail "ENABLE_ZAPRET2 must be true or false"
fi
if [[ "${ENABLE_ZAPRET2:-}" == true || -e /etc/systemd/system/mtproto-zapret2.service ]]; then
    fail "The tunnel bypasses host OUTPUT. Remove zapret2 first with python3 -I $INSTALL_DIR/setup_zapret2.py --remove"
fi

is_true() {
    case "${1,,}" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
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

get_mask_port() {
    local cfg="$1"
    awk '
        BEGIN { in_censorship = 0 }
        /^[[:space:]]*\[censorship\][[:space:]]*$/ { in_censorship = 1; next }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { in_censorship = 0; next }
        in_censorship {
            line = $0
            sub(/#.*/, "", line)
            if (line ~ /^[[:space:]]*mask_port[[:space:]]*=/) {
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

# ── Argument parsing ────────────────────────────────────────
AWG_CONF="${1:-}"
TUNNEL_MODE="${2:-direct}"

[[ -n "$AWG_CONF" ]] || fail "Usage: bash setup_tunnel.sh /path/to/awg-client.conf [direct|preserve|middleproxy]"
[[ -f "$AWG_CONF" ]] || fail "Config file not found: $AWG_CONF"
[[ $EUID -eq 0 ]] || fail "Run as root: sudo bash setup_tunnel.sh ..."

case "$TUNNEL_MODE" in
    direct|preserve|middleproxy) ;;
    *) fail "Invalid tunnel mode '$TUNNEL_MODE'. Allowed: direct, preserve, middleproxy" ;;
esac

set_use_middle_proxy() {
    local value="$1"
    local cfg="$INSTALL_DIR/config.toml"

    if grep -Eq '^[[:space:]]*use_middle_proxy[[:space:]]*=' "$cfg"; then
        sed -i "0,/^[[:space:]]*use_middle_proxy[[:space:]]*=/{s/^[[:space:]]*use_middle_proxy[[:space:]]*=.*/use_middle_proxy = ${value}/}" "$cfg"
        return
    fi

    if grep -Eq '^[[:space:]]*\[general\][[:space:]]*$' "$cfg"; then
        sed -i "0,/^[[:space:]]*\[general\][[:space:]]*$/s//[general]\nuse_middle_proxy = ${value}/" "$cfg"
        return
    fi

    local tmp_cfg
    tmp_cfg="$(mktemp "${cfg}.XXXXXX")" || return 1
    if { printf '[general]\nuse_middle_proxy = %s\n\n' "$value" && cat "$cfg"; } > "$tmp_cfg" &&
        chown --reference="$cfg" "$tmp_cfg" && chmod --reference="$cfg" "$tmp_cfg" &&
        mv -fT -- "$tmp_cfg" "$cfg"; then
        return 0
    fi
    rm -f -- "$tmp_cfg"
    return 1
}

# ── Validate proxy is installed ─────────────────────────────
[[ -f "$INSTALL_DIR/mtproto-proxy" ]] || fail "mtproto-proxy not found at $INSTALL_DIR. Run install.sh first."
[[ -f "$INSTALL_DIR/config.toml" ]] || fail "config.toml not found at $INSTALL_DIR."

PORT="$(get_server_port "$INSTALL_DIR/config.toml")"
PORT="${PORT:-443}"

# ── Step 1: Install AmneziaWG ───────────────────────────────
info "Installing AmneziaWG..."
if command -v awg &>/dev/null; then
    ok "AmneziaWG already installed"
else
    apt-get update -qq
    apt-get install -y software-properties-common >/dev/null 2>&1
    add-apt-repository -y ppa:amnezia/ppa
    apt-get update -qq
    apt-get install -y amneziawg-tools >/dev/null 2>&1
    ok "AmneziaWG installed"
fi

# ── Step 2: Copy AWG config ─────────────────────────────────
info "Installing AmneziaWG config..."
mkdir -p "$AWG_CONF_DIR"
if [[ "$(realpath "$AWG_CONF")" != "$(realpath "$AWG_CONF_DIR/awg0.conf" 2>/dev/null)" ]]; then
    cp "$AWG_CONF" "$AWG_CONF_DIR/awg0.conf"
fi
chmod 600 "$AWG_CONF_DIR/awg0.conf"
ok "Config installed to $AWG_CONF_DIR/awg0.conf"

# ── Step 3: Create netns setup script ───────────────────────
info "Creating network namespace setup script..."
cat > "$NETNS_SCRIPT" << 'NETNS_EOF'
#!/bin/bash
set -e
NS_NAME="tg_proxy_ns"
MAIN_IF=$(ip route get 8.8.8.8 | awk '{printf $5}')

# Cleanup previous run
ip netns del $NS_NAME 2>/dev/null || true
ip link del veth_main 2>/dev/null || true

# Enable forwarding
sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Create namespace
ip netns add $NS_NAME

# Setup DNS for namespace
mkdir -p /etc/netns/$NS_NAME
cat > /etc/netns/$NS_NAME/resolv.conf << EOF2
nameserver 8.8.8.8
nameserver 1.1.1.1
EOF2

# Create veth pair: host <-> namespace
ip link add veth_main type veth peer name veth_ns
ip link set veth_ns netns $NS_NAME

# Configure host side
ip addr add 10.200.200.1/24 dev veth_main
ip link set veth_main up

# Configure namespace side
ip netns exec $NS_NAME ip addr add 10.200.200.2/24 dev veth_ns
ip netns exec $NS_NAME ip link set veth_ns up
ip netns exec $NS_NAME ip link set lo up
ip netns exec $NS_NAME ip route add default via 10.200.200.1

# Bring up AmneziaWG INSIDE the namespace (host network stays untouched)
ip netns exec $NS_NAME awg-quick up /etc/amnezia/amneziawg/awg0.conf

# Policy routing: response packets to external clients go back through veth,
# not through the AWG tunnel (which would blackhole them)
ip netns exec $NS_NAME ip rule add from 10.200.200.2 table 100 priority 100
ip netns exec $NS_NAME ip route add default via 10.200.200.1 table 100

# NAT on host: forward incoming :443 to proxy inside namespace
iptables -t nat -D PREROUTING -i $MAIN_IF -p tcp --dport 443 -j DNAT --to-destination 10.200.200.2:443 2>/dev/null || true
iptables -t nat -A PREROUTING -i $MAIN_IF -p tcp --dport 443 -j DNAT --to-destination 10.200.200.2:443
iptables -t nat -D POSTROUTING -s 10.200.200.0/24 -o $MAIN_IF -j MASQUERADE 2>/dev/null || true
iptables -t nat -A POSTROUTING -s 10.200.200.0/24 -o $MAIN_IF -j MASQUERADE

# Allow forwarding between host and namespace
iptables -D FORWARD -i $MAIN_IF -o veth_main -j ACCEPT 2>/dev/null || true
iptables -A FORWARD -i $MAIN_IF -o veth_main -j ACCEPT
iptables -D FORWARD -i veth_main -o $MAIN_IF -j ACCEPT 2>/dev/null || true
iptables -A FORWARD -i veth_main -o $MAIN_IF -j ACCEPT

echo "Network namespace $NS_NAME ready, awg0 tunnel active inside namespace"
NETNS_EOF
sed -i "s/--dport 443/--dport $PORT/g" "$NETNS_SCRIPT"
sed -i "s/10.200.200.2:443/10.200.200.2:$PORT/g" "$NETNS_SCRIPT"
chmod +x "$NETNS_SCRIPT"
ok "Created $NETNS_SCRIPT"

# ── Step 4: Patch systemd service ───────────────────────────
info "Patching systemd service for tunnel mode..."
cat > "$SERVICE_FILE" << 'SVC_EOF'
[Unit]
Description=MTProto Proxy (Zig) via AmneziaWG Tunnel
Documentation=https://github.com/sleep3r/mtproto.zig
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
PermissionsStartOnly=true
User=mtproto
Group=mtproto
WorkingDirectory=/opt/mtproto-proxy
ExecStartPre=/usr/local/bin/setup_netns.sh
ExecStart=/sbin/ip netns exec tg_proxy_ns /opt/mtproto-proxy/mtproto-proxy /opt/mtproto-proxy/config.toml
KillSignal=SIGTERM
TimeoutStopSec=25
Restart=always
RestartSec=3

# Capabilities needed for netns + privileged port binding
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_SYS_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_SYS_ADMIN

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/opt/mtproto-proxy

# Limits
LimitNOFILE=131582
TasksMax=65535

[Install]
WantedBy=multi-user.target
SVC_EOF
systemctl daemon-reload
ok "Systemd service patched for tunnel mode"

# ── Step 5: Apply selected tunnel mode ──────────────────────
info "Applying tunnel mode: $TUNNEL_MODE..."
MODE_STATUS=""
case "$TUNNEL_MODE" in
    direct)
        set_use_middle_proxy false
        MODE_STATUS="Direct mode for regular DC traffic (media keeps MiddleProxy path when available)"
        ;;
    preserve)
        MODE_STATUS="Preserved existing use_middle_proxy setting from config"
        ;;
    middleproxy)
        set_use_middle_proxy true
        MODE_STATUS="MiddleProxy mode enabled for regular and media traffic"
        ;;
esac
ok "$MODE_STATUS"

if grep -Eq '^[[:space:]]*tag[[:space:]]*=' "$INSTALL_DIR/config.toml"; then
    ok "Promotion tag preserved"
fi

if ! grep -Eq '^[[:space:]]*tag[[:space:]]*=' "$INSTALL_DIR/config.toml"; then
    if [[ -f "$INSTALL_DIR/env.sh" ]]; then
        TAG_FROM_ENV="$(awk -F= '/^[[:space:]]*export[[:space:]]+TAG[[:space:]]*=/{gsub(/"/,"",$2); gsub(/[[:space:]]/,"",$2); print tolower($2)}' "$INSTALL_DIR/env.sh" | head -1)"
        if [[ "$TAG_FROM_ENV" =~ ^[0-9a-f]{32}$ ]]; then
            if grep -Eq '^[[:space:]]*\[server\][[:space:]]*$' "$INSTALL_DIR/config.toml"; then
                sed -i "0,/^[[:space:]]*\[server\][[:space:]]*$/s//[server]\ntag = \"${TAG_FROM_ENV}\"/" "$INSTALL_DIR/config.toml"
                ok "Promotion tag restored from env.sh"
            fi
        fi
    fi
fi

CONFIGURED_PUBLIC_IP="$(awk '
    BEGIN { in_server = 0; value = "" }
    /^[[:space:]]*\[server\][[:space:]]*$/ { in_server = 1; next }
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { in_server = 0; next }
    in_server && /^[[:space:]]*public_ip[[:space:]]*=/ {
        line = $0
        sub(/#.*/, "", line)
        split(line, parts, "=")
        value = parts[2]
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
        gsub(/^"|"$/, "", value)
    }
    END { print value }
' "$INSTALL_DIR/config.toml" 2>/dev/null || true)"

if [[ -n "$CONFIGURED_PUBLIC_IP" && "$CONFIGURED_PUBLIC_IP" != "<SERVER_IP>" ]]; then
    PUBLIC_IP="$CONFIGURED_PUBLIC_IP"
    ok "Keeping configured public_ip ($PUBLIC_IP)"
else
    PUBLIC_IP=$(curl -s4 --max-time 5 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')
    if [[ -n "$PUBLIC_IP" ]]; then
        if grep -Eq '^[[:space:]]*public_ip[[:space:]]*=' "$INSTALL_DIR/config.toml"; then
            sed -i "s/^[[:space:]]*public_ip[[:space:]]*=.*/public_ip = \"$PUBLIC_IP\"/" "$INSTALL_DIR/config.toml"
        else
            sed -i "/^\[server\]/a public_ip = \"$PUBLIC_IP\"" "$INSTALL_DIR/config.toml"
        fi
        ok "Injected public IP ($PUBLIC_IP) into config"
    fi
fi

MASK_PORT="$(get_mask_port "$INSTALL_DIR/config.toml")"
MASK_PORT="${MASK_PORT:-443}"
if [[ "$MASK_PORT" != "443" ]]; then
    MASK_DOMAIN="$(get_config_value "$INSTALL_DIR/config.toml" "censorship" "tls_domain" "")"
    MASKING_SETUP="${INSTALL_DIR}/setup_masking.sh"
    if [[ ! -x "$MASKING_SETUP" ]]; then
        MASKING_SETUP="$(dirname "$0")/setup_masking.sh"
    fi

    if [[ -x "$MASKING_SETUP" && -n "$MASK_DOMAIN" ]]; then
        info "Refreshing Caddy masking listener for tunnel netns..."
        if MASK_DOMAIN="$MASK_DOMAIN" MASK_PORT="$MASK_PORT" MASK_SET_PUBLIC_IP=0 bash "$MASKING_SETUP" "$MASK_DOMAIN" < /dev/null; then
            ok "Caddy masking listener refreshed on 10.200.200.1:${MASK_PORT}"
        else
            warn "Caddy masking refresh failed; local masking may not be reachable from the proxy netns"
        fi
    else
        warn "setup_masking.sh not found or tls_domain missing; could not refresh Caddy tunnel listener"
    fi
fi

MASK_MONITOR_SCRIPT="${INSTALL_DIR}/setup_mask_monitor.sh"
if [[ ! -x "$MASK_MONITOR_SCRIPT" ]]; then
    MASK_MONITOR_SCRIPT="$(dirname "$0")/setup_mask_monitor.sh"
fi

if [[ -x "$MASK_MONITOR_SCRIPT" ]]; then
    info "Ensuring masking health monitor is installed..."
    bash "$MASK_MONITOR_SCRIPT" --quiet || warn "Masking monitor install failed"
else
    warn "setup_mask_monitor.sh not found; masking self-healing monitor not installed"
fi

# ── Step 6: Restart proxy ───────────────────────────────────
info "Restarting proxy..."
systemctl restart mtproto-proxy
sleep 2

if systemctl is-active --quiet mtproto-proxy; then
    ok "Proxy is running inside AmneziaWG tunnel"
else
    fail "Proxy failed to start. Check: journalctl -u mtproto-proxy -n 30"
fi

# An already-enabled WEB deployment must follow the data plane into the network
# namespace: Caddy reaches 10.200.200.1, while the relay opens MTProto streams to
# 10.200.200.2. Re-running the idempotent Caddy-only helper updates those trusted
# addresses and keeps ordinary MTProto enabled on the same public listener.
WEB_ENABLED="$(get_config_value "$INSTALL_DIR/config.toml" "web" "enabled" "false")"
WEB_DOMAIN="$(get_config_value "$INSTALL_DIR/config.toml" "web" "domain" "")"
WEB_BASE_PATH="$(get_config_value "$INSTALL_DIR/config.toml" "web" "base_path" "")"
WEB_ONLY="$(get_config_value "$INSTALL_DIR/config.toml" "web" "only" "false")"
case "${WEB_ENABLED,,}" in
    1|true|yes|on)
        WEB_SETUP="${INSTALL_DIR}/setup_web.sh"
        if [[ ! -x "$WEB_SETUP" ]]; then
            WEB_SETUP="$(dirname "$0")/setup_web.sh"
        fi

        if [[ -x "$WEB_SETUP" && -n "$WEB_DOMAIN" ]]; then
            info "Refreshing WEB relay and Caddy route for tunnel netns..."
            if INSTALL_DIR="$INSTALL_DIR" bash "$WEB_SETUP" "$WEB_DOMAIN" < /dev/null; then
                ok "WEB relay now uses the tunnel-aware backend and Caddy listener"
            else
                fail "WEB relay refresh failed; ordinary proxy is running but WEB routing is not ready"
            fi
        else
            fail "WEB proxy is enabled, but setup_web.sh or [web].domain is missing"
        fi
        ;;
esac

# ── Step 7: Validate tunnel connectivity ────────────────────
info "Validating Telegram DC connectivity through tunnel..."
FAIL=0
for dc_ip in 149.154.175.50 149.154.167.50 149.154.175.100 149.154.167.91 91.108.56.100; do
    if ip netns exec $NS_NAME nc -zw3 "$dc_ip" 443 2>/dev/null; then
        ok "DC $dc_ip reachable"
    else
        warn "DC $dc_ip NOT reachable"
        FAIL=1
    fi
done

if [[ $FAIL -eq 1 ]]; then
    warn "Some DCs are not reachable. Check your AWG config / VPN server."
fi

# ── Print result ────────────────────────────────────────────
# Extract first user secret
SECRET="$(get_first_user_secret "$INSTALL_DIR/config.toml")"
TLS_DOMAIN="$(get_config_value "$INSTALL_DIR/config.toml" "censorship" "tls_domain" "wb.ru")"
DOMAIN_HEX=$(echo -n "$TLS_DOMAIN" | xxd -p | tr -d '\n')
if [[ -n "$SECRET" ]]; then
    EE_SECRET="ee${SECRET}${DOMAIN_HEX}"
else
    EE_SECRET=""
fi

echo ""
echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"
echo -e "${BOLD}  AmneziaWG Tunnel configured successfully!${RESET}"
echo -e "${CYAN}══════════════════════════════════════════════════${RESET}"
echo ""
echo -e "  ${DIM}Status:${RESET}  systemctl status mtproto-proxy"
echo -e "  ${DIM}Logs:${RESET}    journalctl -u mtproto-proxy -f"
echo -e "  ${DIM}Tunnel:${RESET}  ip netns exec $NS_NAME awg show"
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
case "${WEB_ENABLED,,}" in
    1|true|yes|on)
        if [[ -n "$WEB_DOMAIN" ]]; then
            WEB_LINK_HELPER="${INSTALL_DIR}/web_link.sh"
            if [[ ! -r "$WEB_LINK_HELPER" ]]; then
                WEB_LINK_HELPER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/web_link.sh"
            fi
            [[ -r "$WEB_LINK_HELPER" ]] || fail "WEB link helper not found; update web_link.sh together with setup_tunnel.sh"
            # shellcheck source=deploy/web_link.sh
            source "$WEB_LINK_HELPER"
            WEB_LINK_ADDRESS="$(web_proxy_link_address "$WEB_DOMAIN" "$WEB_BASE_PATH")"
            WEB_LINK_SECRET="$(web_proxy_link_secret "dd${SECRET}" "$WEB_BASE_PATH")"
            echo ""
            echo -e "  ${BOLD}WEB connection link:${RESET}"
            echo -e "  ${CYAN}tg://webproxy?server=${WEB_LINK_ADDRESS}&secret=${GREEN}${WEB_LINK_SECRET}${RESET}"
            echo -e "  ${DIM}t.me/webproxy?server=${WEB_LINK_ADDRESS}&secret=${WEB_LINK_SECRET}${RESET}"
        fi
        ;;
esac
else
echo -e "  ${RED}Unable to build link:${RESET} no valid 32-hex secret found in [access.users]"
fi
echo ""
echo -e "  ${BOLD}Architecture:${RESET}"
echo -e "  ${GREEN}✓${RESET} Proxy runs inside isolated network namespace"
echo -e "  ${GREEN}✓${RESET} AmneziaWG tunnel active (host network untouched)"
echo -e "  ${GREEN}✓${RESET} ${MODE_STATUS}"
echo -e "  ${GREEN}✓${RESET} SSH and host services unaffected by tunnel"
echo ""
