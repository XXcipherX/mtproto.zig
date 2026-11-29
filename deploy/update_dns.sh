#!/bin/bash

# Also sourced by ipv6-hop.sh. Credentials and the domain come from the caller.
cloudflare_lookup_record() {
    local type="$1" response
    response="$(curl -fsS --max-time 15 --get \
        "https://api.cloudflare.com/client/v4/zones/${CF_ZONE}/dns_records" \
        -H "Authorization: Bearer ${CF_TOKEN}" \
        --data-urlencode "type=${type}" --data-urlencode "name=${DNS_NAME}")" || return
    jq -ce '
        if .success == true and (.result | type == "array") then .result[0] // {}
        else error("Cloudflare DNS lookup failed")
        end
    ' <<< "$response"
}

cloudflare_write_record() {
    local type="$1" address="$2" record="$3" id body response method=POST
    local url="https://api.cloudflare.com/client/v4/zones/${CF_ZONE}/dns_records"
    id="$(jq -er '.id // ""' <<< "$record")" || return
    if [[ -n "$id" ]]; then
        method=PUT
        url+="/$id"
    fi
    body="$(jq -cn --arg type "$type" --arg name "$DNS_NAME" --arg content "$address" \
        '{type: $type, name: $name, content: $content, ttl: 60, proxied: false}')" || return
    response="$(curl -fsS --max-time 15 -X "$method" "$url" \
        -H "Authorization: Bearer ${CF_TOKEN}" -H "Content-Type: application/json" \
        --data "$body")" || return
    jq -e '.success == true' <<< "$response" >/dev/null
}

update_ipv4_dns() {
    local new_ip="${1:-}" octet ip_a ip_b ip_c ip_d record
    if [[ -z "$new_ip" ]]; then
        echo "Usage: $0 <new_ip>" >&2
        return 1
    fi

    if [[ -f .env ]]; then
        # shellcheck source=/dev/null
        source .env
    fi
    if [[ -z "${CF_TOKEN:-}" || -z "${CF_ZONE:-}" ]]; then
        echo "WARNING: CF_TOKEN or CF_ZONE not set in .env. Skipping DNS update." >&2
        return 0
    fi
    if [[ ! "${DNS_NAME:-}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
        echo "ERROR: set DNS_NAME to a valid hostname" >&2
        return 1
    fi
    if [[ ! "$new_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        echo "ERROR: invalid IPv4 address: $new_ip" >&2
        return 1
    fi
    IFS=. read -r ip_a ip_b ip_c ip_d <<< "$new_ip"
    for octet in "$ip_a" "$ip_b" "$ip_c" "$ip_d"; do
        if (( 10#$octet > 255 )); then
            echo "ERROR: invalid IPv4 address: $new_ip" >&2
            return 1
        fi
    done

    record="$(cloudflare_lookup_record A)" || return
    cloudflare_write_record A "$new_ip" "$record" || return
    echo "DNS A record updated for $DNS_NAME to $new_ip"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -eo pipefail
    update_ipv4_dns "$@"
fi
