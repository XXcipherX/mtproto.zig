#!/bin/bash
# IPv6 address rotation for MTProto Proxy. The installers invoke it every five
# minutes. --auto instead checks the journal and rotates on the ban heuristic.
# Set IPV6_PREFIX, DNS_NAME, CF_TOKEN and CF_ZONE in env.sh or the environment.
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/mtproto-proxy}"
ENV_FILE="${ENV_FILE:-${INSTALL_DIR}/env.sh}"
if [[ -f "$ENV_FILE" ]]; then
    # shellcheck source=/dev/null
    source "$ENV_FILE"
fi
# shellcheck source=deploy/update_dns.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/update_dns.sh"

IPV6_PREFIX="${IPV6_PREFIX:-}"
IPV6_PREFIX="${IPV6_PREFIX%::}"
IPV6_PREFIX="${IPV6_PREFIX%:}"
INTERFACE="${IPV6_INTERFACE:-${INTERFACE:-eth0}}"
DNS_NAME="${DNS_NAME:-${MASK_DOMAIN:-}}"
CF_TOKEN="${CLOUDFLARE_TOKEN:-${CF_TOKEN:-}}"
CF_ZONE="${CF_ZONE_ID:-${CF_ZONE:-}}"
STATE_FILE="${STATE_FILE:-/tmp/mtproto-ipv6-current}"
PENDING_FILE="$STATE_FILE.pending"
LOG_FILE="${LOG_FILE:-/var/log/mtproto-ipv6-hop.log}"
PROXY_SERVICE="${PROXY_SERVICE:-mtproto-proxy}"
BAN_THRESHOLD="${BAN_THRESHOLD:-10}"

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE" >&2; }

require_rotation_config() {
    if [[ -z "$IPV6_PREFIX" || -z "$DNS_NAME" || -z "$CF_TOKEN" || -z "$CF_ZONE" ]]; then
        log "Set IPV6_PREFIX, DNS_NAME, CF_TOKEN and CF_ZONE before rotating IPv6"
        exit 1
    fi
}

random_ipv6() {
    local suffix
    suffix="$(openssl rand -hex 8)" || return
    printf '%s:%s:%s:%s:%s\n' "$IPV6_PREFIX" "${suffix:0:4}" "${suffix:4:4}" "${suffix:8:4}" "${suffix:12:4}"
}

save_hop_state() {
    local file="$1" value="$2" temporary
    temporary="$(mktemp "${file}.XXXXXX")" || return
    if ! printf '%s\n' "$value" > "$temporary" || ! mv -fT -- "$temporary" "$file"; then
        rm -f -- "$temporary"
        return 1
    fi
}

wait_for_address() {
    local address="$1" entry attempt
    for attempt in {1..10}; do
        entry="$(ip -6 -o addr show dev "$INTERFACE" to "$address/128")" || return
        if [[ "$entry" == *" dadfailed"* ]]; then break; fi
        if [[ -n "$entry" && "$entry" != *" tentative"* ]]; then return 0; fi
        sleep 0.5
    done
    log "IPv6 $address did not become usable on $INTERFACE"
    return 1
}

rotate_ipv6() (
    exec 9>/run/mtproto-ipv6-hop.lock || return
    flock -w 5 9 || { log "Another IPv6 rotation is in progress"; return 1; }

    local file record old_ip= new_ip previous_ttl old_entry
    for file in "$STATE_FILE" "$PENDING_FILE"; do
        if [[ -L "$file" || ( -e "$file" && ( ! -f "$file" || ! -O "$file" ) ) ]]; then
            log "Refusing unsafe IPv6 state file $file"
            return 1
        fi
    done
    if [[ -f "$STATE_FILE" ]]; then
        IFS= read -r old_ip < "$STATE_FILE" || return
        [[ "$old_ip" =~ ^[0-9a-fA-F:]+$ && "$old_ip" == *:* ]] || return 1
    fi
    record="$(cloudflare_lookup_record AAAA)" || { log "Cloudflare AAAA lookup failed"; return 1; }

    if [[ -f "$PENDING_FILE" ]]; then
        read -r new_ip previous_ttl < "$PENDING_FILE" || return
    else
        new_ip="$(random_ipv6)" || return
        # Cloudflare uses 1 to represent Auto (300 seconds for DNS-only records).
        previous_ttl="$(jq -er 'if .ttl == 1 then 300 else .ttl // 60 end' <<< "$record")" || return
        save_hop_state "$PENDING_FILE" "$new_ip $previous_ttl" || return
    fi
    [[ "$new_ip" =~ ^[0-9a-fA-F:]+$ && "$new_ip" == *:* && "$previous_ttl" =~ ^[1-9][0-9]*$ ]] || return 1

    ip -6 addr replace "$new_ip/64" dev "$INTERFACE" || return
    wait_for_address "$new_ip" || return

    # If the write may have reached Cloudflare before a failed response, keep
    # both addresses. Retry this candidate and its original TTL on the next run.
    if ! cloudflare_write_record AAAA "$new_ip" "$record"; then
        log "Cloudflare AAAA update was not confirmed. Kept both addresses for retry."
        return 1
    fi
    if [[ -n "$old_ip" && "$old_ip" != "$new_ip" ]]; then
        old_entry="$(ip -6 -o addr show dev "$INTERFACE" to "$old_ip/128")" || return
        if [[ -n "$old_entry" ]]; then
            ip -6 addr change "$old_ip/64" dev "$INTERFACE" \
                preferred_lft 0 valid_lft "$previous_ttl" || return
        fi
    fi
    save_hop_state "$STATE_FILE" "$new_ip" || return
    rm -f -- "$PENDING_FILE" || return
    log "Published IPv6 $new_ip for $DNS_NAME"
)

recent_timeouts() {
    journalctl -u "$PROXY_SERVICE" --since "60 seconds ago" --no-pager -q 2>/dev/null \
        | grep -c "Handshake timeout" || true
}

case "${1:-}" in
    --check)
        echo "Current IPv6: $(cat "$STATE_FILE" 2>/dev/null || echo 'none')"
        echo "Recent Handshake timeouts: $(recent_timeouts)"
        ;;
    --auto)
        require_rotation_config
        log "Auto-hop mode started (ban threshold: ${BAN_THRESHOLD} timeouts/60s)"
        while true; do
            if [[ -f "$PENDING_FILE" ]] || (( $(recent_timeouts) >= BAN_THRESHOLD )); then
                rotate_ipv6 || log "IPv6 rotation did not finish. Will retry."
                sleep 60
            else
                sleep 15
            fi
        done
        ;;
    *)
        require_rotation_config
        rotate_ipv6
        ;;
esac
