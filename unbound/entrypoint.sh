#!/bin/sh
set -e
. /usr/local/lib/fips-dns/roots.sh
state=/run/fips-dns-unbound
mkdir -p "$state"
rm -f "$state/started"

# Self-heal messages from healthcheck.sh reach `docker compose logs unbound`
# through this file: the health check runs in its own exec, which cannot write
# to Unbound's stdout (/proc/1/fd is closed to it once Unbound drops root).
# Kept across restarts (the line saying why it restarted is written just
# before); trimmed when it grows past 64 KB.
touch "$state/heal.log"
[ "$(wc -c < "$state/heal.log")" -lt 65536 ] || : > "$state/heal.log"
tail -n0 -F "$state/heal.log" 2>/dev/null &

# Start once the root servers answer, so a fresh install or a reboot does not
# begin with every lookup failing ("failed to get a delegation (eg. prime
# failure)") while Docker's network is still coming up. Never wait forever: a
# network that cannot reach the roots at all is reported by the health check,
# and Unbound must be up to keep serving cached answers.
waited=0
until roots_answer; do
  [ "$waited" -eq 0 ] && echo "Waiting for the root DNS servers to answer: $ROOTS_WHY"
  waited=$((waited + 1))
  if [ "$waited" -ge 6 ]; then
    echo "Root DNS servers still do not answer ($ROOTS_WHY). Starting anyway; lookups fail until this network reaches them (see docs: gotchas)."
    break
  fi
  sleep 5
done

# Refresh the DNSSEC root trust anchor (RFC 5011). unbound-anchor exits 1 when
# it updated the file, which is success here; it falls back to its built-in
# anchor if the network is not up yet.
unbound-anchor -a /var/lib/unbound/root.key || true
chown unbound:unbound /var/lib/unbound/root.key
unbound-checkconf /etc/unbound/unbound.conf

# The health check's clock: no self-heal in the first minute after a start.
date +%s > "$state/started"
rm -f "$state/stuck"
exec unbound -d -c /etc/unbound/unbound.conf
