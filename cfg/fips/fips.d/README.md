Firewall drop-ins for fips0, read by upstream's fips.nft (`*.nft` only).

`dns-allow.nft` is written by the namespace owner (`fips/allow-apply.sh`)
from `cfg/allow.list` (add devices with `./fips-dns allow <npub> [name]`,
`scripts/allow.sh add`, or on the dashboard). Do not edit it by hand: the next
change to the list rewrites it. Both files are gitignored.

Everything not allowed here is dropped on fips0. The namespace owner
(`fips-dns-netns`) reloads the table within 2 seconds of a change.
