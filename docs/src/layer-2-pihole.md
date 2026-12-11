# Layer 2: Pi-hole

Pi-hole sits in front of Unbound: the filtering and visibility layer.

- **Upstream = Unbound only** (`127.0.0.1#5335`). No Google/Cloudflare
  fallback.
- **Port 53 only on `fips0` and the internal `eth0`.** `fips0` is the FIPS
  mesh interface, where your devices arrive (filtered by the allow list, see
  [Layer 3](layer-3-fips.md)). `eth0` is `10.232.53.10` on the internal
  `fips-dns-net` bridge, which only the hub and whole-house DNS use. Nothing
  publishes port 53 from the namespace to the host or the internet.
- **`.fips` names** are passed to the FIPS daemon's own resolver on
  `[::1]:5354`.
- Blocklists and per-client rules apply to every allowed device, wherever it
  is.
- Admin page for seeing what's being blocked, per device, at
  `http://localhost:8053/admin` **on the server only** (published to
  loopback). Password: `PIHOLE_PASSWORD` in `.env`, chosen during install.

**Check:** an allowed device resolves through Pi-hole, ads and trackers are
blocked, and the query log shows the device's mesh address with Unbound as
the only upstream.

## Design notes

- Pi-hole shares the namespace held by `fips-dns-netns`
  (`network_mode: service:netns`), so it can bind the mesh interface
  directly.
- dnsmasq runs with `interface=fips0`, `interface=eth0` and `bind-dynamic`,
  which binds each address as it appears. `fips0` only exists once the FIPS
  daemon is up, and it may come back after a daemon restart; `bind-dynamic`
  follows it without restarting Pi-hole.
- Like the other joiners, its healthcheck exits if the namespace holder is
  gone, so the restart policy rejoins the new one.
- In the query log each device shows up by its mesh address (`fd…`). The
  dashboard's device list shows which name goes with which address.
