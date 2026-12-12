# Sourced by entrypoint.sh and healthcheck.sh: can this network reach the
# root DNS servers right now?
#
# Unbound answers SERVFAIL "failed to get a delegation (eg. prime failure)"
# for every name when it cannot prime from the roots. That one line has two
# very different causes, and they need opposite handling:
#   - the network cannot reach the roots (no route yet, an outage, a firewall
#     or VPN dropping port 53, a router answering for them): restarting
#     Unbound fixes nothing and throws away the cache it is serving from;
#   - the roots answer, yet Unbound still fails: Unbound itself is stuck, and
#     clearing its state or restarting it is the fix.
# roots_answer tells them apart by asking root servers directly, the way
# Unbound primes: ". NS" over UDP 53, no recursion. A NOERROR answer carrying
# the 13 root servers counts, even from a router that intercepts port 53 and
# answers for the roots (Unbound primes fine through those, measured). A
# refusal, an empty answer or silence does not.
#
# The IPv4 root server addresses (root-servers.org), the same ones Unbound's
# built-in hints use. Three picked at random per call, so one root that is
# down or unreachable from here does not decide it.
ROOT_SERVERS="198.41.0.4 170.247.170.2 192.33.4.12 199.7.91.13 192.203.230.10 192.5.5.241 192.112.36.4 198.97.190.53 192.36.148.17 192.58.128.30 193.0.14.129 199.7.83.42 202.12.27.33"

# roots_answer: 0 when a root server answers with the root zone. Otherwise 1,
# with ROOTS_WHY saying what came back instead. At most 3 x 3 seconds.
roots_answer() {
  ROOTS_WHY=""
  for ip in $(printf '%s\n' $ROOT_SERVERS | shuf -n 3); do
    out=$(timeout 3 drill -o rd @"$ip" . NS 2>&1) 2>/dev/null # no "Terminated" line
    case "$out" in
      *"rcode: NOERROR"*"ANSWER: 13,"*) ROOTS_WHY=""; return 0 ;;
      *"rcode: "*) ROOTS_WHY="a reply came back for root server $ip, but not one a root server gives ($(echo "$out" | grep -m1 -o 'rcode: [A-Z]*'), $(echo "$out" | grep -m1 -o 'flags: [a-z ]*' | sed 's/ *$//')): something on this network (router, VPN, firewall) answers DNS in its place" ;;
      "") ROOTS_WHY="no answer from root server $ip within 3 s" ;;
      *) ROOTS_WHY="root server $ip: $(echo "$out" | head -n1)" ;;
    esac
  done
  return 1
}
