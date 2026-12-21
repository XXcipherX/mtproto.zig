#!/usr/bin/env bash
#
# Docker Compose installer/updater for mtproto.zig.
#
# Usage:
#   curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install_docker_compose.sh \
#     | sudo env TLS_DOMAIN=proxy.example.com bash
#
# Optional environment:
#   IMAGE=ghcr.io/xxcipherx/mtproto.zig:latest
#   AUTO_IMAGE_CPU_VARIANT=true|false
#   INSTALL_DIR=/opt/mtproto-proxy
#   PORT=443
#   PUBLIC_IP=proxy.example.com
#   SECRET=<32 hex chars>
#   USE_MIDDLE_PROXY=true|false
#   ENABLE_MASKING=true|false
#   ENABLE_WEB=true|false WEB_DOMAIN=web.example.com WEB_ONLY=true|false
#   WEB_BASE_PATH=<canonical path>|none  # omitted: generate on first enable, preserve on update
#   ENABLE_TCPMSS=true|false
#   ENABLE_SYNFIX=true|false
#   ENABLE_ZAPRET2=true|false  # optional host service, off on fresh installs
#   SYNFIX_RATE=30/minute
#   SYNFIX_BURST=1
#   SYNFIX_ACTION=drop|reject|icmp-host-unreachable
#   MASK_PORT=8443
#   CADDY_IMAGE=caddy:2-alpine
#   GHCR_USER=<user> GHCR_TOKEN=<token>   # for private GHCR packages

set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/mtproto-proxy}"
REPO_RAW_URL="${REPO_RAW_URL:-https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main}"
DEFAULT_IMAGE_REPO="${DEFAULT_IMAGE_REPO:-ghcr.io/xxcipherx/mtproto.zig}"
DEFAULT_IMAGE_TAG="${DEFAULT_IMAGE_TAG:-latest}"
IMAGE="${IMAGE:-}"
AUTO_IMAGE_CPU_VARIANT="${AUTO_IMAGE_CPU_VARIANT:-true}"
PORT="${PORT:-443}"
USE_MIDDLE_PROXY="${USE_MIDDLE_PROXY:-true}"
ENABLE_MASKING="${ENABLE_MASKING:-true}"
if [[ -v ENABLE_WEB ]]; then ENABLE_WEB_EXPLICIT=true; else ENABLE_WEB_EXPLICIT=false; fi
ENABLE_WEB="${ENABLE_WEB:-false}"
WEB_DOMAIN="${WEB_DOMAIN:-}"
if [[ -v WEB_BASE_PATH ]]; then WEB_BASE_PATH_EXPLICIT=true; else WEB_BASE_PATH_EXPLICIT=false; fi
WEB_BASE_PATH="${WEB_BASE_PATH:-}"
if [[ -v WEB_ONLY ]]; then WEB_ONLY_EXPLICIT=true; else WEB_ONLY_EXPLICIT=false; fi
WEB_ONLY="${WEB_ONLY:-false}"
ENABLE_TCPMSS="${ENABLE_TCPMSS:-false}"
ENABLE_SYNFIX="${ENABLE_SYNFIX:-false}"
SYNFIX_RATE="${SYNFIX_RATE:-30/minute}"
SYNFIX_BURST="${SYNFIX_BURST:-1}"
SYNFIX_ACTION="${SYNFIX_ACTION:-drop}"
MASK_PORT="${MASK_PORT:-8443}"
MASK_ACME_ROOT="${MASK_ACME_ROOT:-${MASK_SITE_ROOT:-/var/www/certbot}}"
CADDY_IMAGE="${CADDY_IMAGE:-caddy:2-alpine}"
COMPOSE_FILE="${INSTALL_DIR}/compose.yml"
ENV_FILE="${INSTALL_DIR}/.env"
CONFIG_FILE="${INSTALL_DIR}/config.toml"
SERVICE_NAME="mtproto-proxy"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
MASKING_OK=false
TCPMSS_OK=false
SYNFIX_OK=false
AUTO_SELECTED_CPU_IMAGE=false

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

info() { echo -e "${CYAN}>${RESET} $*"; }
ok() { echo -e "${GREEN}+${RESET} $*"; }
warn() { echo -e "${RED}!${RESET} $*"; }
fail() { echo -e "${RED}x${RESET} $*" >&2; exit 1; }

is_true() {
    case "${1,,}" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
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

bool_literal() {
    if is_true "$1"; then
        printf 'true'
    else
        printf 'false'
    fi
}

host_supports_amd64_v3() {
    local arch flags
    arch="$(uname -m 2>/dev/null || true)"
    case "$arch" in
        x86_64|amd64) ;;
        *) return 1 ;;
    esac

    [[ -r /proc/cpuinfo ]] || return 1
    flags="$(awk -F: '/flags/ { print " " tolower($2) " "; exit }' /proc/cpuinfo 2>/dev/null)"
    [[ -n "$flags" ]] || return 1

    local flag
    for flag in aes avx avx2 bmi1 bmi2 f16c fma movbe xsave sse4_1 sse4_2 ssse3 popcnt; do
        [[ "$flags" == *" ${flag} "* ]] || return 1
    done
}

select_default_image() {
    if [[ -n "$IMAGE" ]]; then
        return
    fi

    IMAGE="${DEFAULT_IMAGE_REPO}:${DEFAULT_IMAGE_TAG}"
    if is_true "$AUTO_IMAGE_CPU_VARIANT" && host_supports_amd64_v3; then
        IMAGE="${DEFAULT_IMAGE_REPO}:${DEFAULT_IMAGE_TAG}-amd64-v3"
        AUTO_SELECTED_CPU_IMAGE=true
    fi
}

validate_domain() {
    local domain="$1"
    [[ "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]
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
            sub(/[;#].*/, "", line)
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

domain_to_hex() {
    printf '%s' "$1" | od -An -tx1 | tr -d ' \n'
}

detect_compose() {
    if docker compose version >/dev/null 2>&1; then
        COMPOSE=(docker compose)
    else
        fail "Docker Compose v2 plugin is not installed"
    fi
}

docker_install() {
    local installer
    installer="$(mktemp)"
    if curl -fsSL https://get.docker.com -o "$installer" && sh "$installer"; then
        rm -f "$installer"
    else
        rm -f "$installer"
        return 1
    fi
}

install_packages() {
    info "Installing Docker and required tools..."
    apt-get update -qq < /dev/null || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl openssl iptables iptables-persistent netfilter-persistent util-linux xxd jq git python3 < /dev/null

    if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
        info "Installing Docker Engine and Compose plugin from get.docker.com..."
        docker_install || fail "Docker installation failed"
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now docker >/dev/null 2>&1 || true
    fi
    command -v docker >/dev/null 2>&1 || fail "docker command not found after Docker install"
    detect_compose
    ok "Docker is ready"
}

fetch_helper_scripts() {
    info "Fetching deployment helper scripts..."
    local file temporary
    for file in setup_masking.sh setup_web.sh web_link.sh add_user.sh setup_synfix.sh setup_mask_monitor.sh ipv6-hop.sh update_dns.sh; do
        curl -fsSL "${REPO_RAW_URL}/deploy/${file}" -o "${INSTALL_DIR}/${file}" \
            || fail "Failed to download deploy/${file}"
        chmod 0755 "${INSTALL_DIR}/${file}"
    done
    # Keep the existing management command usable if an update is interrupted.
    temporary="$(mktemp "${INSTALL_DIR}/.setup_zapret2.XXXXXX")"
    if ! curl -fsSL "${REPO_RAW_URL}/deploy/setup_zapret2.py" -o "$temporary" || [[ ! -s "$temporary" ]]; then
        rm -f -- "$temporary"
        fail "Failed to download deploy/setup_zapret2.py"
    fi
    chmod 0755 "$temporary"
    mv -fT -- "$temporary" "${INSTALL_DIR}/setup_zapret2.py"
    curl -fsSL "${REPO_RAW_URL}/deploy/capture_template.py" -o "${INSTALL_DIR}/capture_template.py" \
        || true
    curl -fsSL "${REPO_RAW_URL}/deploy/web_probe.py" -o "${INSTALL_DIR}/web_probe.py" \
        || fail "Failed to download deploy/web_probe.py"
    chmod 0755 "${INSTALL_DIR}/web_probe.py"
    ok "Deployment helpers installed to ${INSTALL_DIR}"
}

write_compose_file() {
    cat > "$COMPOSE_FILE" <<'EOF'
services:
  mtproto-proxy:
    image: ${MTPROTO_IMAGE:-ghcr.io/xxcipherx/mtproto.zig:latest}
    container_name: mtproto-proxy
    restart: unless-stopped
    stop_grace_period: 25s
    network_mode: host
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    volumes:
      - ./config.toml:/etc/mtproto-proxy/config.toml:ro
    logging:
      driver: json-file
      options:
        max-size: 10m
        max-file: "3"
EOF

    if is_true "$ENABLE_MASKING"; then
        cat >> "$COMPOSE_FILE" <<'EOF'

  mtproto-mask-caddy:
    image: ${CADDY_IMAGE:-caddy:2-alpine}
    container_name: mtproto-mask-caddy
    restart: unless-stopped
    network_mode: host
    user: "0:0"
    volumes:
      - ./Caddyfile.mask:/etc/caddy/Caddyfile:ro
      - ${MASK_ACME_ROOT:-/var/www/certbot}:${MASK_ACME_ROOT:-/var/www/certbot}:ro
      - ${INSTALL_DIR:-/opt/mtproto-proxy}/caddy/ssl:${INSTALL_DIR:-/opt/mtproto-proxy}/caddy/ssl:ro
      - ./caddy/web:/etc/caddy/web:ro
      - ./caddy/data:/data
      - ./caddy/config:/config
    logging:
      driver: json-file
      options:
        max-size: 10m
        max-file: "3"
EOF
    fi

    cat >> "$COMPOSE_FILE" <<'EOF'

  mtproto-web-relay:
    profiles: ["web"]
    image: ${MTPROTO_IMAGE:-ghcr.io/xxcipherx/mtproto.zig:latest}
    container_name: mtproto-web-relay
    restart: unless-stopped
    network_mode: host
    command: ["web-relay", "/etc/mtproto-proxy/config.toml"]
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    volumes:
      - ./config.toml:/etc/mtproto-proxy/config.toml:ro
    logging:
      driver: json-file
      options:
        max-size: 10m
        max-file: "3"

EOF

    cat > "$ENV_FILE" <<EOF
INSTALL_DIR=${INSTALL_DIR}
MTPROTO_IMAGE=${IMAGE}
CADDY_IMAGE=${CADDY_IMAGE}
MASK_ACME_ROOT=${MASK_ACME_ROOT}
EOF
    if is_true "$ENABLE_WEB"; then
        printf 'COMPOSE_PROFILES=web\n' >> "$ENV_FILE"
    fi
}

write_compose_service() {
    local docker_bin
    command -v systemctl >/dev/null 2>&1 || fail "systemd is required for Docker Compose install"
    docker_bin="$(command -v docker)"

    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=MTProto Proxy (Docker Compose)
After=network-online.target docker.service
Wants=network-online.target docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${INSTALL_DIR}
ExecStart=${docker_bin} compose --env-file ${ENV_FILE} -f ${COMPOSE_FILE} up -d
ExecReload=${docker_bin} compose --env-file ${ENV_FILE} -f ${COMPOSE_FILE} up -d --force-recreate --no-deps mtproto-proxy
ExecStop=${docker_bin} compose --env-file ${ENV_FILE} -f ${COMPOSE_FILE} down
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
    ok "Systemd wrapper ready: ${SERVICE_NAME}.service"
}

# Publish a complete root-only file without opening the live path for writing.
write_private_file() {
    local destination="$1" temporary
    temporary="$(mktemp "${destination}.XXXXXX")" || return 1
    if cat > "$temporary" && chown root:root "$temporary" && chmod 0600 "$temporary" &&
        mv -fT -- "$temporary" "$destination"; then
        return 0
    fi
    rm -f -- "$temporary"
    return 1
}

write_config_if_missing() {
    local mask_bool use_middle_proxy_bool mask_port_line=""

    if [[ -f "$CONFIG_FILE" ]]; then
        ok "Config already exists, keeping ${CONFIG_FILE}"
        SECRET="$(get_first_user_secret "$CONFIG_FILE")"
        TLS_DOMAIN="$(get_config_value "$CONFIG_FILE" "censorship" "tls_domain" "${TLS_DOMAIN:-}")"
        PORT="$(get_config_value "$CONFIG_FILE" "server" "port" "$PORT")"
        PUBLIC_IP="$(get_config_value "$CONFIG_FILE" "server" "public_ip" "${PUBLIC_IP:-$TLS_DOMAIN}")"
        return
    fi

    TLS_DOMAIN="${TLS_DOMAIN:-${MASK_DOMAIN:-${DNS_NAME:-}}}"
    if [[ -z "${TLS_DOMAIN:-}" ]]; then
        fail "Set TLS_DOMAIN=proxy.example.com (or MASK_DOMAIN/DNS_NAME) before running the installer"
    fi
    validate_domain "$TLS_DOMAIN" || fail "Invalid TLS_DOMAIN: ${TLS_DOMAIN}"

    SECRET="${SECRET:-$(openssl rand -hex 16)}"
    [[ "$SECRET" =~ ^[0-9A-Fa-f]{32}$ ]] || fail "SECRET must be 32 hex characters"
    SECRET="${SECRET,,}"

    PUBLIC_IP="${PUBLIC_IP:-$TLS_DOMAIN}"
    use_middle_proxy_bool="$(bool_literal "$USE_MIDDLE_PROXY")"
    mask_bool="$(bool_literal "$ENABLE_MASKING")"
    if is_true "$ENABLE_MASKING"; then mask_port_line="mask_port = ${MASK_PORT}"$'\n'; fi

    write_private_file "$CONFIG_FILE" <<EOF
[general]
use_middle_proxy = ${use_middle_proxy_bool}

[server]
port = ${PORT}
public_ip = "${PUBLIC_IP}"
max_connections = 512
idle_timeout_sec = 120
handshake_timeout_sec = 15

[censorship]
tls_domain = "${TLS_DOMAIN}"
mask = ${mask_bool}
fast_mode = true
${mask_port_line}
[access.users]
user = "${SECRET}"
EOF
    ok "Generated ${CONFIG_FILE}"
}

is_compose_service() {
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl cat "$SERVICE_NAME" 2>/dev/null \
        | grep -Eq 'Description=MTProto Proxy \(Docker Compose\)|ExecStart=.*[[:space:]]compose[[:space:]].*-f[[:space:]].*compose\.yml[[:space:]]up[[:space:]]-d'
}

stop_legacy_service() {
    command -v systemctl >/dev/null 2>&1 || return 0
    systemctl is-active --quiet "$SERVICE_NAME" || return 0

    if is_compose_service; then
        info "Existing ${SERVICE_NAME}.service is already Docker Compose-managed; keeping it running until proxy reload"
        return
    fi

    warn "Stopping legacy host ${SERVICE_NAME}.service to free port ${PORT}"
    systemctl stop "$SERVICE_NAME" || true
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
}

docker_login_if_needed() {
    if [[ -n "${GHCR_USER:-}" && -n "${GHCR_TOKEN:-}" ]]; then
        info "Logging in to ghcr.io as ${GHCR_USER}"
        printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "$GHCR_USER" --password-stdin >/dev/null
    fi
}

start_or_reload_compose_service() {
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl reload "$SERVICE_NAME"
    else
        systemctl start "$SERVICE_NAME"
    fi
}

refresh_config_vars() {
    TLS_DOMAIN="$(get_config_value "$CONFIG_FILE" "censorship" "tls_domain" "${TLS_DOMAIN:-}")"
    PUBLIC_IP="$(get_config_value "$CONFIG_FILE" "server" "public_ip" "${PUBLIC_IP:-$TLS_DOMAIN}")"
    PORT="$(get_config_value "$CONFIG_FILE" "server" "port" "$PORT")"
    MASK_PORT="$(get_config_value "$CONFIG_FILE" "censorship" "mask_port" "$MASK_PORT")"
    SECRET="$(get_first_user_secret "$CONFIG_FILE")"
}

apply_firewall_and_tcpmss() {
    refresh_config_vars
    PORT="${PORT:-443}"

    if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "active"; then
        ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
        ok "Opened port ${PORT} in ufw"
    fi

    # TCPMSS clamping is a legacy fallback. With PQ-capable Caddy masking it is
    # disabled by default because tiny MSS can hurt media throughput. Sweep both
    # rule spellings so an update removes the old loopback-inclusive form.
    if command -v iptables >/dev/null 2>&1; then
        local tcpmss_v4_removed=false
        while iptables -w 10 -t mangle -D OUTPUT -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
            tcpmss_v4_removed=true
        done
        while iptables -w 10 -t mangle -D OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
            tcpmss_v4_removed=true
        done
        if is_true "$ENABLE_TCPMSS"; then
            iptables -w 10 -t mangle -A OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88
            iptables -w 10 -t mangle -C OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88
            TCPMSS_OK=true
            ok "TCPMSS=88 clamping applied to external IPv4 traffic (loopback excluded)"
        elif $tcpmss_v4_removed; then
            ok "Removed legacy IPv4 TCPMSS=88 clamping"
        else
            info "Skipping TCPMSS=88 clamping (set ENABLE_TCPMSS=true for legacy fallback)"
        fi
        save_ipv4_iptables
    else
        warn "iptables not found; TCPMSS cleanup skipped"
    fi

    if command -v ip6tables >/dev/null 2>&1; then
        local tcpmss_v6_removed=false
        while ip6tables -w 10 -t mangle -D OUTPUT -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
            tcpmss_v6_removed=true
        done
        while ip6tables -w 10 -t mangle -D OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; do
            tcpmss_v6_removed=true
        done
        if is_true "$ENABLE_TCPMSS"; then
            if ip6tables -w 10 -t mangle -A OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88 2>/dev/null; then
                ip6tables -w 10 -t mangle -C OUTPUT ! -o lo -p tcp --sport "$PORT" --tcp-flags SYN,ACK SYN,ACK -j TCPMSS --set-mss 88
                TCPMSS_OK=true
                ok "TCPMSS=88 clamping applied to external IPv6 traffic (loopback excluded)"
            else
                info "IPv6 TCPMSS skipped"
            fi
        elif $tcpmss_v6_removed; then
            ok "Removed legacy IPv6 TCPMSS=88 clamping"
        else
            info "Skipping IPv6 TCPMSS=88 clamping"
        fi
        save_ipv6_iptables
    fi
}

setup_ipv6_hopping() {
    if [[ -n "${CF_TOKEN:-}" && -n "${CF_ZONE:-}" ]]; then
        DNS_NAME="${DNS_NAME:-$TLS_DOMAIN}"
        if [[ -z "${IPV6_PREFIX:-}" ]]; then
            warn "Skipping IPv6 hopping setup: set IPV6_PREFIX together with CF_TOKEN/CF_ZONE"
            return
        fi

        write_private_file "${INSTALL_DIR}/env.sh" <<EOF
export CF_TOKEN="${CF_TOKEN}"
export CF_ZONE="${CF_ZONE}"
export DNS_NAME="${DNS_NAME}"
export IPV6_PREFIX="${IPV6_PREFIX}"
export IPV6_INTERFACE="${IPV6_INTERFACE:-eth0}"
EOF

        cat > /etc/cron.d/mtproto-ipv6 <<EOF
*/5 * * * * root ${INSTALL_DIR}/ipv6-hop.sh >> /var/log/mtproto-ipv6-hop.log 2>&1
EOF
        chmod 644 /etc/cron.d/mtproto-ipv6
        "${INSTALL_DIR}/ipv6-hop.sh" >/dev/null 2>&1 || true
        ok "IPv6 auto-hopping configured for ${DNS_NAME}"
    else
        info "Skipping IPv6 hopping setup (CF_TOKEN and CF_ZONE not set)"
    fi
}

setup_masking_and_synfix() {
    refresh_config_vars

    if is_true "$ENABLE_MASKING"; then
        [[ -n "$TLS_DOMAIN" ]] || fail "Masking requires TLS_DOMAIN or [censorship].tls_domain"
        info "Setting up Self-domain Caddy Masking..."
        if MTPROTO_DOCKER_INSTALL=1 COMPOSE_FILE="$COMPOSE_FILE" ENV_FILE="$ENV_FILE" MASK_DOMAIN="$TLS_DOMAIN" MASK_PORT="$MASK_PORT" bash "${INSTALL_DIR}/setup_masking.sh" "$TLS_DOMAIN" < /dev/null; then
            MASKING_OK=true
            refresh_config_vars
        else
            warn "Masking setup failed. Check DNS A record and TCP/80 reachability."
        fi
    else
        warn "Self-domain Caddy Masking disabled by ENABLE_MASKING=false"
    fi

    if is_true "$ENABLE_SYNFIX"; then
        info "Setting up inbound SYN pacing..."
        if PORT="$PORT" SYNFIX_RATE="$SYNFIX_RATE" SYNFIX_BURST="$SYNFIX_BURST" SYNFIX_ACTION="$SYNFIX_ACTION" bash "${INSTALL_DIR}/setup_synfix.sh" < /dev/null; then
            SYNFIX_OK=true
            ok "Inbound SYN pacing configured"
        else
            warn "Inbound SYN pacing setup failed"
        fi
    else
        info "Skipping inbound SYN pacing (set ENABLE_SYNFIX=true to install)"
    fi
}

restore_existing_web_settings() {
    if is_true "$(get_config_value "$CONFIG_FILE" "web" "enabled" "false")"; then
        if ! $ENABLE_WEB_EXPLICIT; then
            ENABLE_WEB=true
        fi
        if [[ -z "$WEB_DOMAIN" ]]; then
            WEB_DOMAIN="$(get_config_value "$CONFIG_FILE" "web" "domain" "")"
        fi
        info "Preserving the existing WEB proxy configuration for ${WEB_DOMAIN}"
        if ! $WEB_ONLY_EXPLICIT; then
            WEB_ONLY="$(get_config_value "$CONFIG_FILE" "web" "only" "false")"
        fi
    fi
}

setup_web_proxy() {
    if ! is_true "$ENABLE_WEB"; then
        if $ENABLE_WEB_EXPLICIT && is_true "$(get_config_value "$CONFIG_FILE" "web" "enabled" "false")"; then
            info "Disabling the existing WEB proxy because ENABLE_WEB=false was requested..."
            MTPROTO_DOCKER_INSTALL=1 INSTALL_DIR="$INSTALL_DIR" COMPOSE_FILE="$COMPOSE_FILE" ENV_FILE="$ENV_FILE" \
                bash "${INSTALL_DIR}/setup_web.sh" --remove < /dev/null
            return
        fi
        is_true "$WEB_ONLY" && fail "WEB_ONLY=true requires ENABLE_WEB=true"
        info "WEB proxy disabled (set ENABLE_WEB=true WEB_DOMAIN=web.example.com to enable)"
        return
    fi
    [[ -n "$WEB_DOMAIN" ]] || fail "ENABLE_WEB=true requires WEB_DOMAIN=web.example.com"
    is_true "$ENABLE_MASKING" || fail "WEB proxy requires ENABLE_MASKING=true for ACME and SNI routing"
    info "Setting up Telegram WEB proxy on ${WEB_DOMAIN}..."
    local only_arg="--no-only"
    local base_path_args=()
    if is_true "$WEB_ONLY"; then only_arg="--only"; fi
    if $WEB_BASE_PATH_EXPLICIT; then base_path_args=(--base-path "$WEB_BASE_PATH"); fi
    MTPROTO_DOCKER_INSTALL=1 INSTALL_DIR="$INSTALL_DIR" COMPOSE_FILE="$COMPOSE_FILE" ENV_FILE="$ENV_FILE" \
        WEB_DOMAIN="$WEB_DOMAIN" bash "${INSTALL_DIR}/setup_web.sh" "$only_arg" "${base_path_args[@]}" "$WEB_DOMAIN" < /dev/null
}

validate_masking() {
    local attempt
    local masking_valid=false
    refresh_config_vars
    if ! is_true "$ENABLE_MASKING"; then
        return 0
    fi
    [[ -n "$TLS_DOMAIN" ]] || return 0
    [[ -n "$MASK_PORT" ]] || return 0

    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if curl -sk --max-time 3 --resolve "${TLS_DOMAIN}:${MASK_PORT}:127.0.0.1" "https://${TLS_DOMAIN}:${MASK_PORT}/" >/dev/null 2>&1; then
            ok "Masking validation passed (${TLS_DOMAIN} via 127.0.0.1:${MASK_PORT})"
            masking_valid=true
            break
        fi
        sleep 1
    done

    if ! $masking_valid; then
        warn "Masking validation failed: ${TLS_DOMAIN} via 127.0.0.1:${MASK_PORT} is not responding"
    fi

    if systemctl is-active --quiet mtproto-mask-health.timer; then
        ok "Masking health monitor timer is active"
    else
        warn "Masking health monitor timer is not active"
    fi
}

print_summary() {
    local link_secret domain_hex web_only web_base_path web_link_address web_link_secret_value
    TLS_DOMAIN="$(get_config_value "$CONFIG_FILE" "censorship" "tls_domain" "$TLS_DOMAIN")"
    PUBLIC_IP="$(get_config_value "$CONFIG_FILE" "server" "public_ip" "$PUBLIC_IP")"
    PORT="$(get_config_value "$CONFIG_FILE" "server" "port" "$PORT")"
    SECRET="$(get_first_user_secret "$CONFIG_FILE")"
    web_only="$(get_config_value "$CONFIG_FILE" "web" "only" "false")"
    web_base_path="$(get_config_value "$CONFIG_FILE" "web" "base_path" "")"
    domain_hex="$(domain_to_hex "$TLS_DOMAIN")"

    # shellcheck source=deploy/web_link.sh
    source "${INSTALL_DIR}/web_link.sh"

    echo ""
    echo -e "${BOLD}${CYAN}Docker Compose install complete${RESET}"
    echo ""
    echo -e "  ${DIM}Image:${RESET}   ${IMAGE}"
    echo -e "  ${DIM}Config:${RESET}  ${CONFIG_FILE}"
    echo -e "  ${DIM}Compose:${RESET} ${COMPOSE_FILE}"
    echo -e "  ${DIM}Status:${RESET}  systemctl status ${SERVICE_NAME}"
    echo -e "  ${DIM}Compose:${RESET} docker compose --env-file ${ENV_FILE} -f ${COMPOSE_FILE} ps"
    echo -e "  ${DIM}Logs:${RESET}    docker compose --env-file ${ENV_FILE} -f ${COMPOSE_FILE} logs -f"
    echo ""

    if [[ -n "$SECRET" ]]; then
        link_secret="ee${SECRET}${domain_hex}"
        if ! is_true "$web_only"; then
            echo -e "  ${BOLD}Connection link:${RESET}"
            echo -e "  ${CYAN}tg://proxy?server=${PUBLIC_IP}&port=${PORT}&secret=${GREEN}${link_secret}${RESET}"
            echo ""
            echo -e "  ${DIM}t.me/proxy?server=${PUBLIC_IP}&port=${PORT}&secret=${link_secret}${RESET}"
        fi
        if is_true "$ENABLE_WEB" && [[ -n "$WEB_DOMAIN" ]]; then
            web_link_address="$(web_proxy_link_address "$WEB_DOMAIN" "$web_base_path")"
            web_link_secret_value="$(web_proxy_link_secret "dd${SECRET}" "$web_base_path")"
            echo ""
            echo -e "  ${BOLD}WEB connection link:${RESET}"
            echo -e "  ${CYAN}tg://webproxy?server=${web_link_address}&secret=${GREEN}${web_link_secret_value}${RESET}"
            echo -e "  ${DIM}t.me/webproxy?server=${web_link_address}&secret=${web_link_secret_value}${RESET}"
        fi
    else
        warn "Unable to build link: no valid 32-hex secret found in [access.users]"
    fi

    echo ""
    echo -e "  ${BOLD}DPI Bypass:${RESET}"
    echo -e "  ${GREEN}+${RESET} Anti-Replay Cache"
    if $TCPMSS_OK; then
        echo -e "  ${GREEN}+${RESET} TCPMSS=88"
    else
        echo -e "  ${DIM}o TCPMSS=88 (disabled by default; set ENABLE_TCPMSS=true for legacy fallback)${RESET}"
    fi
    if $SYNFIX_OK; then
        echo -e "  ${GREEN}+${RESET} Inbound SYN pacing (${SYNFIX_RATE}, burst ${SYNFIX_BURST}, ${SYNFIX_ACTION})"
    elif is_true "$ENABLE_SYNFIX"; then
        echo -e "  ${RED}!${RESET} Inbound SYN pacing"
    else
        echo -e "  ${DIM}o Inbound SYN pacing (optional; set ENABLE_SYNFIX=true)${RESET}"
    fi
    if $MASKING_OK; then
        echo -e "  ${GREEN}+${RESET} Self-domain Caddy Masking"
    else
        echo -e "  ${RED}!${RESET} Self-domain Caddy Masking"
    fi
    if is_true "$(get_config_value "$CONFIG_FILE" "censorship" "desync" "false")"; then
        echo -e "  ${GREEN}+${RESET} Split-TLS"
    else
        echo -e "  ${DIM}o Split-TLS (disabled; set [censorship].desync=true to enable)${RESET}"
    fi
}

[[ $EUID -eq 0 ]] || fail "Run as root"
if [[ -v ENABLE_ZAPRET2 && "$ENABLE_ZAPRET2" != true && "$ENABLE_ZAPRET2" != false ]]; then
    fail "ENABLE_ZAPRET2 must be true or false"
fi

declare -a COMPOSE

select_default_image
mkdir -p "$INSTALL_DIR"
install_packages
fetch_helper_scripts
write_config_if_missing
restore_existing_web_settings
write_compose_file
stop_legacy_service
write_compose_service
docker_login_if_needed

info "Pulling ${IMAGE}"
if ! "${COMPOSE[@]}" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" pull; then
    if $AUTO_SELECTED_CPU_IMAGE; then
        warn "Pull failed for auto-selected CPU image ${IMAGE}; falling back to ${DEFAULT_IMAGE_REPO}:${DEFAULT_IMAGE_TAG}"
        IMAGE="${DEFAULT_IMAGE_REPO}:${DEFAULT_IMAGE_TAG}"
        AUTO_SELECTED_CPU_IMAGE=false
        write_compose_file
        info "Pulling ${IMAGE}"
        "${COMPOSE[@]}" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" pull || fail "Docker image pull failed"
    else
        fail "Docker image pull failed"
    fi
fi

apply_firewall_and_tcpmss
setup_ipv6_hopping
setup_masking_and_synfix
setup_web_proxy

info "Starting/reloading mtproto-proxy Docker Compose service"
if start_or_reload_compose_service; then
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        ok "Proxy service started/reloaded"
    else
        fail "Proxy start/reload finished but service is not active. Check: journalctl -u ${SERVICE_NAME} --no-pager -n 50"
    fi
else
    fail "Proxy failed to start/reload. Check: journalctl -u ${SERVICE_NAME} --no-pager -n 50"
fi

validate_masking
print_summary

python3 -I "$INSTALL_DIR/setup_zapret2.py" < /dev/null \
    || fail "Proxy started, but optional zapret2 setup failed"
