#!/usr/bin/env bash
# Host mode end to end, the way a droplet gets it:
#
#   sudo bash scripts/test-host-node.sh
#
# For a throwaway Linux machine only (CI): it enables ufw on this host,
# installs a systemd service, a stand-in /usr/local/bin/fipsctl and
# /usr/local/bin/fips-dns, and runs real Pi-hole and Unbound containers on
# the host network. It puts all of that back at the end. Needs root, Docker
# with compose, systemd, ufw, ip, dig, python3 and internet access.
#
# The "node": a veth pair, fips0 on this host carrying the node's mesh
# address, its peer in a client network namespace carrying a few device
# addresses. A device asks with dig, from its own address, over fips0.
#
# What it proves:
#   - install.sh --host-node (the generated installer) refuses without ufw
#     active, then installs: it adopts a hand-made "fips-dns allow" rule,
#     keeps a rule it didn't make, and answers the adopted device
#   - a device not on the list gets nothing, the admin page is loopback-only
#   - fips-dns allow / remove through /usr/local/bin, and the service
#     applies a hand edit of cfg/allow.list on its own
#   - nothing answers port 53 outside fips0 and loopback
#   - --lite: Unbound alone on the mesh address, same gate
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

[[ $(id -u) == 0 ]] || { echo "test-host-node: run as root on a throwaway machine"; exit 2; }
for t in docker ufw ip dig python3 systemctl; do command -v $t >/dev/null || { echo "test-host-node: needs $t"; exit 2; }; done

tmp=$(mktemp -d)
CLI=fdhost-cli-$$
ufw_backup=$tmp/ufw-etc
cp -a /etc/ufw "$ufw_backup"
cleanup() {
  set +e
  (cd "$tmp/run/fips-dns" 2>/dev/null && docker compose --profile '*' down -v --remove-orphans >/dev/null 2>&1)
  systemctl disable --now fips-dns-allow.service >/dev/null 2>&1
  rm -f /etc/systemd/system/fips-dns-allow.service /usr/local/bin/fips-dns /usr/local/bin/fipsctl /run/fake-fipsctl-node
  systemctl daemon-reload
  ufw --force disable >/dev/null 2>&1
  rm -rf /etc/ufw && cp -a "$ufw_backup" /etc/ufw
  ip netns del "$CLI" 2>/dev/null
  ip link del fips0 2>/dev/null
  rm -rf /root/ufw-backup-*-fips-dns-host "$tmp"
}
trap cleanup EXIT

fails=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }

install -m 0755 scripts/lib/test-fipsctl.py /usr/local/bin/fipsctl
npub() { fipsctl npub-of "$1"; }
NODE=$(npub node); NODEA=$(fipsctl address "$NODE")
echo "$NODE" > /run/fake-fipsctl-node
OLD=$(npub hand-made); OLDA=$(fipsctl address "$OLD")     # already allowed by hand
SAM=$(npub sam); SAMA=$(fipsctl address "$SAM")           # added with the CLI
STR=$(npub stranger); STRA=$(fipsctl address "$STR")      # never allowed

# ---- the "mesh" ----
ip netns add "$CLI"
ip link add fips0 type veth peer name c0 netns "$CLI"
ip link set fips0 up; ip netns exec "$CLI" ip link set c0 up; ip netns exec "$CLI" ip link set lo up
ip -6 addr add "$NODEA/128" dev fips0 nodad
ip -6 route add fd00::/8 dev fips0
for a in "$OLDA" "$SAMA" "$STRA"; do ip netns exec "$CLI" ip -6 addr add "$a/128" dev c0 nodad; done
ip netns exec "$CLI" ip -6 route add "$NODEA/128" dev c0
# A device asks example.com from its own address; prints the answer or nothing.
ask() { ip netns exec "$CLI" dig +short +time=3 +tries=2 -b "$1" "@$NODEA" example.com A 2>/dev/null | grep -E '^[0-9.]+$' | head -n 1 || true; }
answers() { [[ -n "$(ask "$1")" ]]; }
silent() { [[ -z "$(ask "$1")" ]]; }
# Port 53 listeners other than loopback, fips0's link-local and the node's
# mesh address. Must be none.
stray53() { ss -Hlnu 'sport = :53' | awk '{ print $4 }' | grep -v -e '^127\.' -e '^\[::1\]' -e '%fips0' | grep -vxF "[$NODEA]:53" || true; }
no_stray53() { [[ -z "$(stray53)" ]] || { echo "     stray: $(stray53 | tr '\n' ' ')"; return 1; }; }

# ---- installer from the generated install.sh ----
mkdir -p "$tmp/run"
cp scripts/install.sh "$tmp/run/"
# Build and pull first, before ufw is on, so the image builds don't depend on
# how this runner's Docker and ufw get along.
(PIHOLE_PWHASH=x FIPS_DNS_NODE_ADDR=x docker compose -f docker-compose.host.yml --profile '*' build -q &&
 PIHOLE_PWHASH=x FIPS_DNS_NODE_ADDR=x docker compose -f docker-compose.host.yml --profile full pull -q pihole) >/dev/null

ufw --force reset >/dev/null
check "install refuses while ufw is off" bash -c "cd $tmp/run && ! PIHOLE_PASSWORD=pw bash install.sh --host-node >$tmp/out 2>&1"
check "  and says why" grep -q "ufw is not active" "$tmp/out"

ufw default deny incoming >/dev/null
ufw allow 22/tcp comment 'not ours' >/dev/null
ufw allow in on fips0 proto udp from "$OLDA" to any port 53 comment 'fips-dns allow' >/dev/null
ufw allow in on fips0 proto tcp from "$OLDA" to any port 53 comment 'fips-dns allow' >/dev/null
ufw --force enable >/dev/null

echo "== --host-node (full)"
if (cd "$tmp/run" && PIHOLE_PASSWORD=pw bash install.sh --host-node) >"$tmp/out" 2>&1; then ok "install.sh --host-node"; else bad "install.sh --host-node"; tail -40 "$tmp/out"; exit 1; fi
S=$tmp/run/fips-dns
check "backed up /etc/ufw first" bash -c "ls -d /root/ufw-backup-*-fips-dns-host >/dev/null"
check "adopted the hand-made rule into allow.list" grep -qx "$OLDA (adopted from ufw)" "$S/cfg/allow.list"
check "kept the rule it didn't make" bash -c "ufw status | grep -q 'not ours'"
check ".env says host mode" grep -qx "FIPS_DNS_MODE=host" "$S/.env"
check "PIHOLE_PWHASH written" grep -q "^PIHOLE_PWHASH='\$BALLOON-SHA256" "$S/.env"
check "service running" systemctl is-active --quiet fips-dns-allow.service
check "adopted device answered (Pi-hole -> Unbound)" answers "$OLDA"
check "stranger gets nothing" silent "$STRA"
check "admin page not on the mesh" bash -c "! ip netns exec $CLI timeout 3 bash -c 'echo > /dev/tcp/$NODEA/8053' 2>/dev/null"
check "no DNS listener outside fips0 and loopback" no_stray53

echo "== fips-dns CLI"
check "fips-dns allow (PATH)" fips-dns allow "$SAM" "Sam's phone"
check "Sam answered" answers "$SAMA"
check "fips-dns list shows both live" bash -c "fips-dns list | grep -c '^yes ' | grep -qx 2"
check "fips-dns remove" fips-dns remove "sams phone"
check "Sam gets nothing" silent "$SAMA"
echo "$STR hand edit" >> "$S/cfg/allow.list"
for _ in $(seq 1 15); do answers "$STRA" && break; sleep 1; done
check "a hand edit is applied by the service" answers "$STRA"
check "re-running the installer keeps the list" bash -c "cd $tmp/run && bash install.sh --host-node >/dev/null 2>&1 && grep -q '$STR hand edit' $S/cfg/allow.list"
check "  and still answers" answers "$OLDA"

echo "== --host-node --lite"
if (cd "$tmp/run" && bash install.sh --host-node --lite) >"$tmp/out" 2>&1; then ok "install.sh --host-node --lite"; else bad "--lite"; tail -40 "$tmp/out"; fi
check "Pi-hole gone, Unbound alone" bash -c "! docker ps --format '{{.Names}}' | grep -qx fips-dns-pihole && docker ps --format '{{.Names}}' | grep -qx fips-dns-unbound-lite"
check "lite: listed device answered" answers "$OLDA"
fips-dns remove "$STR" >/dev/null
check "lite: removed device gets nothing" silent "$STRA"
check "lite: no DNS listener outside the mesh address and loopback" no_stray53
check "lite: Unbound is on the mesh address" bash -c "ss -Hlnu 'sport = :53' | awk '{print \$4}' | grep -qxF '[$NODEA]:53'"

echo
if [[ $fails -gt 0 ]]; then echo "test-host-node: $fails failed"; exit 1; fi
echo "test-host-node: all passed"
