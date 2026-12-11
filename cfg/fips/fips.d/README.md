Firewall drop-ins for fips0, read by upstream's fips.nft (`*.nft` only).

`dns-allow.nft` is written by the hub from `cfg/allow.list` (add devices with
`scripts/allow.sh add <npub> [name]` or on the dashboard). Do not edit it by
hand: the next change on the hub rewrites it. Both files are gitignored.

Everything not allowed here is dropped on fips0. The namespace owner
(`fips-dns-netns`) reloads the table within 2 seconds of a change.
