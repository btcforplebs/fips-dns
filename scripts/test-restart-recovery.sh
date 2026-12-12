#!/usr/bin/env bash
# The namespace-owner design, checked on a running stack: restarts never leave
# Pi-hole answering in a dead namespace, and the allow list reaches the loaded
# firewall by itself. Run from the repo root against a stack that is up and
# healthy (docker compose up -d). For CI and throwaway stacks only: it
# restarts containers and edits the allow list on purpose.
#
#   bash scripts/test-restart-recovery.sh
#
# 1. Restart the FIPS daemon: Pi-hole, still in the owner's namespace, answers
#    on the new fips0 address without anyone running a command.
# 2. Restart the namespace owner: every joiner sees its namespace lost eth0,
#    exits, and its restart policy rejoins the new one; Pi-hole answers again
#    and the firewall table is back.
# 3. Add a device to the allow list: its mesh address is in the loaded table
#    within seconds. Remove it: gone again. A drop-in that does not parse is
#    refused and the loaded table stays.
set -uo pipefail
cd "$(dirname "$0")/.."
NETNS=fips-dns-netns
fail=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=1; }

mesh_ip() { docker exec "$NETNS" ip -6 -o addr show dev fips0 scope global 2>/dev/null | awk '{ print $4 }' | cut -d/ -f1 | head -n1; }
# pihole_blocks <label> <tries>: Pi-hole answers on the fips0 address and
# blocks an ad domain (only Pi-hole itself answers 0.0.0.0 for it).
pihole_blocks() {
  local ip="" ad="" i
  for i in $(seq 1 "$2"); do
    ip=$(mesh_ip)
    [[ -n "$ip" ]] && ad=$(docker exec "$NETNS" dig +short +time=3 +tries=1 "@$ip" doubleclick.net A 2>/dev/null | head -1)
    [[ "$ad" == 0.0.0.0 ]] && { ok "$1: Pi-hole answers on fips0 ($ip) and blocks ads"; return 0; }
    sleep 3
  done
  bad "$1: Pi-hole does not answer on fips0 '$ip' (doubleclick.net gave '$ad')"
  docker compose ps
  docker compose logs --tail 30 netns fips pihole
  return 1
}
# Each joiner rejoins on its own next health check (every 15-20 s), so
# Pi-hole answering first says nothing about Unbound: wait up to 60 s for all.
same_ns() {
  local owner c ns i
  for i in $(seq 1 20); do
    owner=$(docker exec "$NETNS" readlink /proc/self/ns/net 2>/dev/null)
    for c in fips-dns fips-dns-unbound fips-dns-pihole; do
      ns=$(docker exec "$c" readlink /proc/self/ns/net 2>/dev/null)
      [[ -n "$owner" && "$ns" == "$owner" ]] || break
    done
    [[ -n "$owner" && "$ns" == "$owner" ]] && { ok "$1: fips, Unbound and Pi-hole are all in the owner's namespace"; return 0; }
    sleep 3
  done
  bad "$1: $c is not in the owner's namespace ($ns vs $owner)"
  return 1
}
table() { docker exec "$NETNS" nft list table inet fips 2>/dev/null; }

pihole_blocks "before" 30 || exit 1
same_ns "before"

docker restart fips-dns >/dev/null
pihole_blocks "after restarting the FIPS daemon" 40
same_ns "after restarting the FIPS daemon"

docker restart "$NETNS" >/dev/null
# Each joiner notices on its next healthcheck (15-30 s) and is restarted.
pihole_blocks "after restarting the namespace owner" 60
same_ns "after restarting the namespace owner"
if grep -q 'counter packets' <<<"$(table)"; then ok "firewall table reloaded with the new owner"; else bad "no firewall table after the owner restart"; fi

# A device key made up for this test (32 random bytes); the hub prints its
# mesh address.
npub=$(docker exec fips-dns-hub /hub allow example-npub 2>/dev/null || true)
if [[ -z "$npub" ]]; then
  bad "the hub could not make a test npub (/hub allow example-npub)"
else
  bash scripts/allow.sh add "$npub" ci-test-device >/dev/null || bad "allow.sh add failed"
  addr=$(bash scripts/allow.sh list | awk -v n="$npub" '$1 == n { print $2 }')
  seen=0
  for _ in $(seq 1 10); do grep -qF "$addr" <<<"$(table)" && { seen=1; break; }; sleep 1; done
  [[ "$seen" == 1 && -n "$addr" ]] && ok "an added device ($addr) is in the loaded table within 10 s" || { bad "added device '$addr' never reached the loaded table"; docker logs "$NETNS" 2>&1 | tail -20; docker exec "$NETNS" sh -c 'ls -la /etc/fips-dns /etc/fips/fips.d; cat /etc/fips/fips.d/dns-allow.nft; FIPS_DNS_BACKEND=nft fips-dns-allow-apply --resolve' 2>&1 | tail -30; }
  bash scripts/allow.sh remove "$npub" >/dev/null || bad "allow.sh remove failed"
  gone=0
  for _ in $(seq 1 10); do grep -qF "$addr" <<<"$(table)" || { gone=1; break; }; sleep 1; done
  [[ "$gone" == 1 ]] && ok "a removed device is gone from the loaded table within 10 s" || bad "removed device '$addr' is still in the loaded table"
fi

# A broken drop-in is refused and the table stays as it was. Written through
# the fips container, which mounts cfg/fips read-write, so the test needs no
# host permissions on cfg/.
before=$(table | grep -c . || true)
docker exec fips-dns sh -c 'echo "this is not nft" > /etc/fips/fips.d/zz-broken.nft'
sleep 5
after=$(table | grep -c . || true)
docker exec fips-dns rm -f /etc/fips/fips.d/zz-broken.nft
if [[ "$before" -gt 0 && "$before" == "$after" ]]; then ok "a drop-in that does not parse leaves the loaded table unchanged"; else bad "a broken drop-in changed the table ($before -> $after lines)"; fi
docker logs --since 30s "$NETNS" 2>&1 | grep -q 'did not parse' && ok "  and the owner says so in its log" || bad "  the owner did not log the refused drop-in"

exit "$fail"
