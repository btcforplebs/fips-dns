#!/bin/sh
# The namespace owner. fips, Pi-hole and Unbound all join this container's
# network namespace, so it holds the firewall and outlives their restarts.
#
# 1. Load upstream's fips.nft (default-deny on fips0) plus the drop-ins in
#    /etc/fips/fips.d before fips0 ever exists. If the load fails, exit: the
#    joiners cannot start without this namespace, so DNS stays closed rather
#    than open.
# 2. Every 2 seconds, rewrite dns-allow.nft from the allow list
#    (/etc/fips-dns/allow.list, fips-dns-allow-apply) when the list changed,
#    and reload when a drop-in changed. A drop-in that does not parse is
#    refused and the loaded table stays as it was. No list file at all leaves
#    dns-allow.nft as it is.
set -u
export FIPS_DNS_BACKEND=nft
allow() { fips-dns-allow-apply --once || true; }
main=/usr/share/fips-dns/fips.nft
stamp() { cat /etc/fips/fips.d/*.nft /etc/fips/fips.d/forward/*.nft 2>/dev/null | sha256sum; }
now() { date -u +%FT%TZ; }

allow
last=$(stamp)
nft -f "$main" || { echo "$(now) firewall table failed to load; not starting" >&2; exit 1; }
echo "$(now) TABLE_LOADED"
while sleep 2; do
  allow
  cur=$(stamp)
  [ "$cur" = "$last" ] && continue
  last=$cur
  if nft -c -f "$main" && nft -f "$main"; then
    echo "$(now) TABLE_RELOADED (allow list changed)"
  else
    echo "$(now) allow list did not parse; the loaded table is unchanged" >&2
  fi
done
