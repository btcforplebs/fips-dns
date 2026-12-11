#!/usr/bin/env bash
# Which devices may ask this server for DNS over the FIPS mesh.
#
#   bash scripts/allow.sh add <npub> [name]   allow a device (its FIPS app's ID)
#   bash scripts/allow.sh remove <npub>       stop allowing it
#   bash scripts/allow.sh list                npub, mesh address, name
#
# The hub keeps the list in cfg/allow.list and writes the firewall drop-in
# cfg/fips/fips.d/dns-allow.nft from it; the namespace owner reloads the
# firewall within 2 seconds. Same as the dashboard's Devices section.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  add|remove|list) ;;
  *) sed -n '4,6p' "$0" | sed 's/^# //'; exit 2 ;;
esac
if docker compose ps --status running --services 2>/dev/null | grep -qx hub; then
  exec docker compose exec -T hub /hub allow "$@"
fi
# The hub is not running: run the same command in a throwaway container.
exec docker compose run --rm --no-deps -T hub allow "$@"
