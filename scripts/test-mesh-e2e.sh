#!/usr/bin/env bash
# End to end over a real FIPS link: a throwaway FIPS node (standing in for a
# phone) links to this stack's node and asks Pi-hole for DNS at the server's
# mesh address. Run from the repo root against a stack that is up and healthy.
# For CI and throwaway stacks only: it adds and removes a device on the allow
# list.
#
#   bash scripts/test-mesh-e2e.sh
#
# 1. Not on the allow list: the device's lookups get no answer (fips.nft's
#    default-deny drops them).
# 2. Added with scripts/allow.sh: answers, and ad domains are blocked.
# 3. Removed again: no answer.
# Steps 1 and 3 are what make step 2 mean anything: a stack that answered
# everyone would pass step 2 alone.
set -uo pipefail
cd "$(dirname "$0")/.."
CLIENT=fips-dns-test-device
fail=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=1; }

image=$(docker inspect -f '{{.Config.Image}}' fips-dns 2>/dev/null)
[[ -n "$image" ]] || { echo "the fips-dns stack is not running"; exit 2; }
server=$(docker exec fips-dns-hub /hub node 2>/dev/null)
server_npub=$(cut -f1 <<<"$server")
server_addr=$(cut -f2 <<<"$server")
[[ "$server_npub" == npub1* && "$server_addr" == fd* ]] || { echo "the hub could not say this node's npub and address (got '$server')"; exit 2; }

work=$(mktemp -d)
cleanup() {
  docker rm -f "$CLIENT" >/dev/null 2>&1
  [[ -n "${client_npub:-}" ]] && bash scripts/allow.sh remove "$client_npub" >/dev/null 2>&1
  # The client wrote its key as root on Linux; clear it from inside.
  docker run --rm -v "$work:/w" --entrypoint sh "$image" -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT
cat > "$work/fips.yaml" <<YAML
node:
  identity:
    persistent: true
tun:
  enabled: true
  name: fips0
  mtu: 1280
transports:
  udp:
    bind_addr: "0.0.0.0:2121"
peers:
  - npub: "$server_npub"
    alias: "fips-dns"
    addresses:
      - transport: udp
        addr: "10.232.53.10:2121"
    connect_policy: auto_connect
YAML
docker run -d --name "$CLIENT" --network fips-dns-net --cap-add NET_ADMIN --cap-add NET_RAW \
  --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -v "$work:/etc/fips" "$image" fips --config /etc/fips/fips.yaml >/dev/null \
  || { echo "could not start the test device"; exit 2; }

client_npub=""
for _ in $(seq 1 30); do
  client_npub=$(docker exec "$CLIENT" cat /etc/fips/fips.pub 2>/dev/null | tr -d ' \n')
  [[ "$client_npub" == npub1* ]] && break
  sleep 1
done
[[ "$client_npub" == npub1* ]] || { bad "the test device made no key"; docker logs "$CLIENT" | tail -20; exit 1; }
ok "test device is up as $client_npub"

# ask <tries>: prints the first A record for example.com, or nothing.
ask() {
  local i a
  for i in $(seq 1 "$1"); do
    a=$(docker exec "$CLIENT" dig +short +time=2 +tries=1 "@$server_addr" example.com A 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | head -n1)
    [[ -n "$a" ]] && { echo "$a"; return; }
    sleep 2
  done
}
# The link and route must exist before a silence means "dropped": ping6 is
# allowed by fips.nft for everyone, so it shows the mesh path works.
reach=0
for _ in $(seq 1 45); do
  docker exec "$CLIENT" ping -6 -c1 -W2 "$server_addr" >/dev/null 2>&1 && { reach=1; break; }
  sleep 2
done
if [[ "$reach" == 1 ]]; then ok "test device reaches the server's mesh address $server_addr over FIPS"; else
  bad "test device never reached $server_addr over FIPS"; docker logs "$CLIENT" 2>&1 | tail -20; docker logs fips-dns 2>&1 | tail -20; exit 1
fi

[[ -z "$(ask 5)" ]] && ok "not on the allow list: no DNS answer (dropped)" || bad "answered a device that is not on the allow list"

bash scripts/allow.sh add "$client_npub" ci-test-device >/dev/null || bad "allow.sh add failed"
a=$(ask 15)
[[ -n "$a" ]] && ok "on the allow list: example.com -> $a" || bad "allowed device got no answer"
ad=$(docker exec "$CLIENT" dig +short +time=2 +tries=1 "@$server_addr" doubleclick.net A 2>/dev/null | head -n1)
[[ -z "$ad" || "$ad" == 0.0.0.0 ]] && ok "  and doubleclick.net is blocked (${ad:-NXDOMAIN})" || bad "  doubleclick.net resolved to $ad"

bash scripts/allow.sh remove "$client_npub" >/dev/null || bad "allow.sh remove failed"
sleep 4
[[ -z "$(ask 3)" ]] && ok "removed again: no DNS answer" || bad "still answered after removal"
exit "$fail"
