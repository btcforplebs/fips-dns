#!/usr/bin/env bash
# Is this server really answering DNS? Asks Pi-hole at this node's mesh
# address (fips0), the address devices use, for a normal name and for an ad
# domain, and at its home-network address when dns-lan is on. The installer
# runs it last and says the answer plainly, because a stack can look healthy
# while answering nothing.
#
#   bash scripts/dns-check.sh                    from the fips-dns folder
#   DNS_CHECK_WAIT=0 bash scripts/dns-check.sh   ask once, no waiting
#
# Waits up to DNS_CHECK_WAIT seconds (default 90) for a just-started Pi-hole.
# Exit 0 when the mesh address answers and blocks ads, 1 when it does not.
#
# The question is asked from inside the shared namespace, so it shows that
# Pi-hole answers on fips0; whether a given device may ask is the allow list's
# job (scripts/allow.sh list), and the firewall only filters traffic that
# arrives over the mesh.
set -uo pipefail
cd "$(dirname "$0")/.."

WAIT=${DNS_CHECK_WAIT:-90}
[[ "$WAIT" =~ ^[0-9]+$ ]] || WAIT=90

in_ns() { docker compose exec -T netns "$@" 2>/dev/null; }
env_value() { sed -n "s/^$1=//p" .env 2>/dev/null | tail -n1; }

mesh_ip() { in_ns ip -6 -o addr show dev fips0 scope global | awk '{ print $4 }' | cut -d/ -f1 | head -n1; }
# answers <server>: "ok" when a normal name resolves and an ad domain is
# blocked, otherwise what went wrong.
answers() {
  local normal ad
  normal=$(in_ns dig +short +time=3 +tries=1 "@$1" example.com A | grep -E '^[0-9]+(\.[0-9]+){3}$' | head -n1)
  [[ -n "$normal" ]] || { echo "no answer"; return; }
  ad=$(in_ns dig +short +time=3 +tries=1 "@$1" doubleclick.net A | head -n1)
  [[ -z "$ad" || "$ad" == "0.0.0.0" ]] || { echo "answers, but did not block an ad domain (got '$ad')"; return; }
  echo ok
}

deadline=$((SECONDS + WAIT))
ip="" mesh="not checked"
while :; do
  ip=$(mesh_ip)
  if [[ -n "$ip" ]]; then
    mesh=$(answers "$ip")
    [[ "$mesh" == ok ]] && break
  else
    mesh="the FIPS tunnel (fips0) is not up yet, so this node has no mesh address"
  fi
  (( SECONDS < deadline )) || break
  sleep 3
done

rc=0
if [[ "$mesh" == ok ]]; then
  echo "✅ This server answers DNS on the FIPS mesh at $ip and blocks ads."
else
  rc=1
  echo "❌ This server is NOT answering DNS on the FIPS mesh${ip:+ at $ip}: $mesh."
  echo "   Devices that use it get no answers. Try, in the fips-dns folder:"
  echo "     docker compose up -d && bash scripts/dns-check.sh"
  echo "   If it still fails: bash scripts/healthcheck.sh"
fi

# The home network, only when dns-lan is on (scripts/dns-lan.sh). Asked from
# the host side, the way a device in the house asks.
if env_value COMPOSE_PROFILES | tr ',' '\n' | grep -qx dns-lan; then
  lan=$(env_value DNS_LAN_BIND)
  if [[ -n "$lan" ]] && in_ns dig +short +time=3 +tries=1 "@$lan" example.com A | grep -qE '^[0-9]+(\.[0-9]+){3}$'; then
    echo "✅ It also answers on the home network at $lan."
  else
    echo "❌ Home-network DNS is on, but this server is NOT answering at ${lan:-its home address}."
    echo "   Check: docker compose ps dns-lan"
  fi
else
  echo "   Home-network DNS is off (devices reach this server through their FIPS app)."
  echo "   To serve the home network too: bash scripts/dns-lan.sh on"
fi
exit "$rc"
