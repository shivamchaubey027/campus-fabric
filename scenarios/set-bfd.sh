#!/usr/bin/env bash
# set-bfd: recompile the lab with BFD on or off and restart the routers so they load the new config.
# intent/campus.yaml is not changed: a temporary copy with the flag flipped is compiled into lab/.
# Run `go run ./cmd/fabricctl compile` (or `set-bfd.sh on`) afterwards to get back to the real intent.
#
#   scenarios/set-bfd.sh off
#   scenarios/set-bfd.sh on
set -euo pipefail

case "${1:-}" in
  on) value=true ;;
  off) value=false ;;
  *) echo "usage: $0 on|off" >&2; exit 2 ;;
esac

tmp=$(mktemp --suffix .yaml)
trap 'rm -f "$tmp"' EXIT
sed -E "s/^([[:space:]]*bfd:[[:space:]]*)(true|false)/\1$value/" intent/campus.yaml > "$tmp"
go run ./cmd/fabricctl compile -intent "$tmp" -out lab

# Routers carry the label campus.role=isp|border|core|building; test hosts are campus.role=host.
routers=$(docker ps --filter label=campus.role --format '{{.Names}} {{.Label "campus.role"}}' | awk '$2 != "host" {print $1}')
docker restart $routers > /dev/null
echo "BFD $1: routers restarted. Wait ~45 s for OSPF and BGP to settle before measuring."
