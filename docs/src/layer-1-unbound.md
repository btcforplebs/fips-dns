# Layer 1: Unbound

Unbound is the recursive resolver at the bottom of the stack: the piece
that actually finds the answer to "what's the address for this domain?".

- **Loopback only.** It listens on `127.0.0.1@5335` inside the shared network
  namespace, so only Pi-hole (in the same namespace) can reach it. No port is
  published to the host, the home network or the mesh.
- **Recursive mode**: walks down from the internet's root servers itself,
  rather than forwarding to Google or Cloudflare. No third party ever sees
  the raw lookup.
- **DNSSEC validation on**, with the root trust anchor kept up to date:
  answers are checked for cryptographic authenticity, not just accepted at
  face value.
- Image: built locally from `unbound/Dockerfile`, a digest-pinned Alpine
  base with exact `unbound` and `drill` package versions, native on arm64
  and amd64. `scripts/check-pins.sh` fails if either pin goes missing.

**Check:** from inside the namespace,
`drill @127.0.0.1 -p 5335 example.com` returns a validated answer with zero
forwarders configured.

## Design notes

- It joins the namespace held by `fips-dns-netns` (`network_mode:
  service:netns`). If that holder restarts, Unbound's healthcheck sees its
  namespace is gone and exits, and its restart policy brings it back inside
  the new one.
- No forward-zone exists anywhere in its config, so every answer comes from
  recursion.
- `qname-minimisation` is on: each server on the way is only told as much of
  the name as it needs (a root server hears `com`, not the full name).
- Private address ranges are refused in public answers, so a public name
  can't be made to point into your home network.
