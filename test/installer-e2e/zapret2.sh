#!/usr/bin/env bash
# Inside the isolated installer host. All clients and packet observations are local.
set -Eeuo pipefail

[[ -f /.dockerenv && -f /workspace/test/installer-e2e/zapret2.sh && "${INSTALLER_E2E:-}" == 1 ]] || exit 1

unit=mtproto-zapret2.service
helper=/opt/mtproto-proxy/setup_zapret2.py
config=/opt/mtproto-proxy/config.toml
original="$(sha256sum "$config")"
containers="$(docker inspect -f '{{.Id}}' mtproto-proxy mtproto-web-relay mtproto-mask-caddy)"
check() { python3 -I "$helper" --status | grep -E '^zapret2 v.* ready on TCP/443'; }
assert_absent() {
    local tables
    tables="$(nft list tables)"
    [[ "$tables" != *mtproto_zapret2* ]]
}
counter() {
    nft -j list table inet "$1" | jq -er \
        '[.nftables[].rule.expr[]? | .counter.packets? | numbers] | if length > 0 then add else error("missing counters") end'
}

check
pid="$(systemctl show -p MainPID --value "$unit")"
test "$(awk '/^Uid:/ {print $2}' "/proc/$pid/status")" -ne 0
ENABLE_ZAPRET2=true python3 -I "$helper"
test "$(systemctl show -p MainPID --value "$unit")" = "$pid"

# The old release must keep serving if fetching latest fails.
if https_proxy=http://127.0.0.1:1 no_proxy='' NO_PROXY='' ENABLE_ZAPRET2=true python3 -I "$helper"; then
    echo "Expected release metadata fetch to fail" >&2
    exit 1
fi
test "$(systemctl show -p MainPID --value "$unit")" = "$pid"
check

# A separate network namespace makes these connections non-loopback, without
# exposing a test port on a public interface. Observe both parts sent by Lua.
ip netns add mt-client
trap 'ip netns del mt-client' EXIT
ip link add mt-server type veth peer name mt-peer netns mt-client
ip addr add 198.18.0.1/30 dev mt-server
ip -6 addr add 2001:db8:1::1/64 dev mt-server nodad
ip link set mt-server up
ip -n mt-client link set lo up
ip -n mt-client addr add 198.18.0.2/30 dev mt-peer
ip -n mt-client -6 addr add 2001:db8:1::2/64 dev mt-peer nodad
ip -n mt-client link set mt-peer up

nft -f - <<'RULES'
create table inet mt_observe
add chain inet mt_observe watch { type filter hook output priority -140; policy accept; }
add rule inet mt_observe watch oifname "mt-server" tcp sport 443 meta mark & 0x40000000 != 0 counter
RULES
trap 'ip netns del mt-client; nft delete table inet mt_observe' EXIT

client() {
    local address="$1" domain="$2" http
    http="$(ip netns exec mt-client curl --noproxy '*' -ksS --max-time 12 \
        --resolve "${domain}:443:${address}" -o /dev/null -w '%{http_code}' "https://${domain}/")"
    test "$http" = 404
}
verify_traffic() {
    local before after
    before="$(counter mt_observe)"
    client "$@"
    after="$(counter mt_observe)"
    (( after >= before + 2 ))
    nft -j list table inet mtproto_zapret2 | jq -e \
        '[.nftables[].rule.expr[]? | .counter.packets? | numbers] | length == 2 and min > 0' >/dev/null
}
verify_traffic 198.18.0.1 mask.example.test
verify_traffic '[2001:db8:1::1]' web.example.test

# TLS on loopback and an unrelated TCP listener must leave the queue untouched.
before="$(counter mtproto_zapret2)"
curl -ksS --max-time 5 --resolve web.example.test:443:127.0.0.1 -o /dev/null https://web.example.test/
python3 -I -m http.server 19443 --bind 198.18.0.1 --directory /var/empty >/dev/null 2>&1 &
other=$!
ip netns exec mt-client curl -sS --retry 4 --retry-connrefused --max-time 5 -o /dev/null http://198.18.0.1:19443/
kill "$other"
wait "$other" || true
test "$(counter mtproto_zapret2)" = "$before"

# Crash, automatic recovery and loss of the consumer must not stop the proxy.
systemctl kill --signal=KILL "$unit"
client '[2001:db8:1::1]' web.example.test
for _ in $(seq 1 30); do
    if systemctl is-active --quiet "$unit" && [[ "$(systemctl show -p MainPID --value "$unit")" != "$pid" ]]; then
        break
    fi
    sleep 1
done
check
test "$(systemctl show -p MainPID --value "$unit")" != "$pid"
systemctl stop "$unit"
assert_absent
client '[2001:db8:1::1]' web.example.test

# Neither a conflicting table nor another service's queue may be claimed.
nft create table inet mtproto_zapret2
if systemctl start "$unit"; then exit 1; fi
systemctl stop "$unit"
nft list table inet mtproto_zapret2
nft delete table inet mtproto_zapret2
nft add chain inet mt_observe foreign_queue
nft add rule inet mt_observe foreign_queue queue flags bypass to 45219
systemctl reset-failed "$unit"
if systemctl start "$unit"; then exit 1; fi
systemctl stop "$unit"
assert_absent
nft list chain inet mt_observe foreign_queue | grep -F '45219'
nft flush chain inet mt_observe foreign_queue
systemctl reset-failed "$unit"
systemctl start "$unit"
check
verify_traffic '[2001:db8:1::1]' web.example.test
if [[ "$1" == debian:12 ]]; then
    ENABLE_ZAPRET2=false python3 -I "$helper"
    python3 -I "$helper" --remove
    assert_absent
    test ! -e /etc/systemd/system/mtproto-zapret2.service
    test ! -e /usr/local/lib/mtproto-zapret2
fi
test "$(sha256sum "$config")" = "$original"
test "$(docker inspect -f '{{.Id}}' mtproto-proxy mtproto-web-relay mtproto-mask-caddy)" = "$containers"
systemctl is-active --quiet mtproto-proxy
client '[2001:db8:1::1]' web.example.test
echo 'zapret2 host lifecycle and traffic checks passed'

# The HTTP checks above exercise the installed shipping image on every distro.
# Use a separate offline pair for the test-only direct DC override (Python 3.12).
if [[ "$1" == ubuntu:24.04 ]]; then
    check
    ip netns add mt-fake-server
    trap 'ip netns del mt-fake-server; ip netns del mt-client; nft delete table inet mt_observe' EXIT
    ip netns add mt-fake-client
    trap 'ip netns del mt-fake-client; ip netns del mt-fake-server; ip netns del mt-client; nft delete table inet mt_observe' EXIT
    ip -n mt-fake-server link add srv type veth peer name cli netns mt-fake-client
    for side in server client; do
        if [[ "$side" == server ]]; then dev=srv; id=1; else dev=cli; id=2; fi
        ip -n "mt-fake-$side" link set lo up
        ip -n "mt-fake-$side" addr add "198.18.1.$id/30" dev "$dev"
        ip -n "mt-fake-$side" -6 addr add "2001:db8:2::$id/64" dev "$dev" nodad
        ip -n "mt-fake-$side" link set "$dev" up
    done
    timeout --kill-after=5 150 ip netns exec mt-fake-server \
        python3 -I -u /workspace/test/installer-e2e/faketls.py
    check
fi
