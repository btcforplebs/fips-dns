#!/bin/sh
# Unbound's container health check, and its self-heal: Docker only marks a
# container "unhealthy" and never restarts it, so this check does it.
#
#   healthcheck.sh [address] [port]   default 127.0.0.1 5335
#   healthcheck.sh --now [address] [port]
#                                     the same, but a stuck Unbound restarts
#                                     on this run (scripts/dns-check.sh)
#
# Passes when Unbound resolves a name nobody has ever asked for. A fixed name
# would be answered from cache and stay green while recursion is broken; a
# random label under .com forces a real round trip to the .com servers, and
# .com is NSEC3-signed, so aggressive NSEC caching cannot synthesize the
# answer locally. NXDOMAIN or NOERROR passes; SERVFAIL, REFUSED or a timeout
# fails.
#
# When it fails, roots.sh asks the root servers directly:
#   - they do not answer: the network is the problem (prints why). Restarting
#     would only drop the cache Unbound serves stale answers from, so it
#     doesn't.
#   - they answer, Unbound still fails: Unbound is stuck. Clear its server
#     and failure caches (unbound-control); if that does not bring it back by
#     the next check, exit Unbound so the restart policy starts a fresh one,
#     at most once every 5 minutes. --now restarts on the first stuck result.
#
# Unbound in the namespace owner's network namespace (docker-compose.yml,
# UNBOUND_NETNS_JOINER=1): if that owner was replaced, this namespace has lost
# eth0; exit (kill 1) so the restart policy rejoins the new one.
. /usr/local/lib/fips-dns/roots.sh
state=/run/fips-dns-unbound
now_flag=0
[ "${1:-}" = "--now" ] && { now_flag=1; shift; }
addr=${1:-127.0.0.1}
port=${2:-5335}

log() {
  msg="$(date -u +%FT%TZ) self-heal: $*"
  echo "$msg"
  echo "$msg" >> "$state/heal.log" 2>/dev/null || true
}

if [ "${UNBOUND_NETNS_JOINER:-0}" = 1 ]; then
  grep -q eth0 /proc/net/dev || { kill 1; exit 1; }
fi

why=""
resolves() {
  label=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
  out=$(timeout 6 drill -p "$port" @"$addr" "hc-$label.com" A 2>&1) 2>/dev/null
  case "$out" in
    *"rcode: NXDOMAIN"*|*"rcode: NOERROR"*) return 0 ;;
    *"rcode: "*) why="hc-$label.com: $(echo "$out" | grep -m1 -o 'rcode: [A-Z]*')" ;;
    *) why="hc-$label.com: no answer from Unbound" ;;
  esac
  return 1
}

if resolves; then
  rm -f "$state/stuck"
  exit 0
fi
first=$why

now=$(date +%s)
if ! started=$(cat "$state/started" 2>/dev/null); then
  echo "$first (Unbound is still starting: entrypoint.sh waits for the root servers first)"
  exit 1
fi
if [ $((now - started)) -lt 60 ] && [ "$now_flag" = 0 ]; then
  echo "$first (Unbound started $((now - started)) s ago)"
  exit 1
fi

if ! roots_answer; then
  rm -f "$state/stuck"
  echo "$first. The root DNS servers do not answer from this network either: $ROOTS_WHY. Not an Unbound fault: it serves cached answers and recovers by itself once they answer."
  exit 1
fi

# The roots answer and Unbound does not: Unbound is stuck. Clear what can
# hold a failure in place (servers marked down, waiting queries, cached
# SERVFAILs and bogus answers), keeping the answer cache.
for c in flush_infra flush_requestlist flush_bogus flush_negative; do
  if [ "$c" = flush_infra ]; then unbound-control -q "$c" all; else unbound-control -q "$c"; fi
done 2>/dev/null
if resolves; then
  rm -f "$state/stuck"
  log "Unbound was failing ($first) while the root servers answered; cleared its server and failure caches and it answers again."
  exit 0
fi

n=$(( $(cat "$state/stuck" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$state/stuck"
last=$(cat "$state/restarted" 2>/dev/null || echo 0)
if [ "$n" -ge 2 ] || [ "$now_flag" = 1 ]; then
  if [ $((now - last)) -ge 300 ] || [ "$now_flag" = 1 ]; then
    echo "$now" > "$state/restarted"
    log "Unbound still fails ($why) although the root servers answer; restarting it."
    sleep 1 # let entrypoint.sh's tail copy that line into the container log
    kill 1
    exit 1
  fi
  echo "$why. Root servers answer, Unbound does not; restarted $((now - last)) s ago, next restart allowed after 300 s."
  exit 1
fi
log "Unbound fails ($why) although the root servers answer; cleared its caches, restarting it if the next check still fails."
exit 1
