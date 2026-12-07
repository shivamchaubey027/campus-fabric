#!/bin/sh
# Containment step: load every router's freshly compiled firewall in place. `nft -f` swaps the whole table in
# one transaction (there is no moment without rules) and routing is not touched, unlike `make reload`.
# Then delete the connection-tracking entries of quarantined addresses, so no open flow survives.
set -eu
cd "$(dirname "$0")/.."
start=$(date +%s%N)
for dir in lab/routers/*/; do
  r=$(basename "$dir")
  [ -s "$dir/nftables.nft" ] || continue
  docker exec "cf-$r" nft -f /etc/frr/nftables.nft
  q=$(sed -n '/set quarantine/,/}/s/.*elements = { \(.*\) }/\1/p' "$dir/nftables.nft" | tr -d ',')
  for a in $q; do
    a=${a%/32}
    n=$(docker exec "cf-$r" conntrack -L -s "$a" 2>/dev/null | wc -l)
    docker exec "cf-$r" conntrack -D -s "$a" >/dev/null 2>&1 || true
    docker exec "cf-$r" conntrack -D -d "$a" >/dev/null 2>&1 || true
    if [ "$n" -gt 0 ]; then echo "  $r: deleted $n tracked connection(s) from $a"; fi
  done
done
end=$(date +%s%N)
echo "firewall applied on every filtering router in $(( (end - start) / 1000000 )) ms"
