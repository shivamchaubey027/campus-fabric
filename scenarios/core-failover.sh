#!/usr/bin/env bash
# core-failover: how long does a user lose traffic when the core router carrying it dies without warning?
#
# A host streams UDP packets to the internet every 10 ms. A few seconds in, the script finds which core
# the stream is using (ECMP picks one per flow, so it must be measured, not assumed), then kills that core
# with `docker kill`: no shutdown, no goodbye, the neighbours' links stay up. That is a silent failure, the
# case BFD exists for. It reports the longest gap the user saw, restarts the core, waits for the network to
# heal, and repeats.
#
#   scenarios/core-failover.sh                     3 runs, hostel-students -> web, udp/53
#   RUNS=5 SRC=eng-staff scenarios/core-failover.sh
#
# BFD on vs off:   scenarios/set-bfd.sh off && scenarios/core-failover.sh
#                  scenarios/set-bfd.sh on  && scenarios/core-failover.sh
#
# Note: only the forward path is chosen on purpose. Replies may come back through the other core, so the
# measured gap is the outage of the path that broke, which is what the user feels.
set -euo pipefail

SRC=${SRC:-hostel-students}      # host that sends
BLD=${BLD:-${SRC%%-*}}           # its building router (hostel-students -> hostel)
DST=${DST:-198.51.100.10}        # web, on the internet
PORT=${PORT:-53}                 # students may use udp/53 to the internet
RUNS=${RUNS:-3}
DURATION=${DURATION:-60s}        # long enough to see OSPF's 40 s dead timer when BFD is off
KILL_AT=${KILL_AT:-10}           # seconds after the stream starts (must be > 5)
LAB=${LAB:-lab}
mkdir -p results
OUT=${OUT:-results/core-failover-$(date +%Y%m%d-%H%M%S).jsonl}

bfd=off
grep -q '^bfd' "$LAB/routers/$BLD/frr.conf" && bfd=on

full_neighbours() { docker exec "cf-$BLD" vtysh -c 'show ip ospf neighbor' 2>/dev/null | grep -c Full || true; }

wait_healthy() {
  for _ in $(seq 1 120); do
    if [ "$(full_neighbours)" -ge 2 ]; then return 0; fi
    sleep 1
  done
  echo "core-failover: $BLD did not get back to 2 Full OSPF neighbours within 120 s" >&2
  exit 1
}

# Packets sent out of one of the building's uplinks so far.
tx() { docker exec "cf-$BLD" cat "/sys/class/net/to-$1/statistics/tx_packets"; }

echo "core-failover: $SRC -> $DST udp/$PORT, BFD $bfd, $RUNS runs, raw results in $OUT"
for run in $(seq 1 "$RUNS"); do
  wait_healthy
  sleep 5 # BFD sessions come up a moment after OSPF

  tmp=$(mktemp)
  docker exec "cf-$SRC" responder stream "$DST" "$PORT" 10ms "$DURATION" > "$tmp" &
  stream=$!

  # Which uplink is the stream using? The one whose packet counter grows faster.
  sleep 3
  a1=$(tx core1); b1=$(tx core2)
  sleep 2
  a2=$(tx core1); b2=$(tx core2)
  if (( a2 - a1 >= b2 - b1 )); then core=core1; else core=core2; fi

  sleep $(( KILL_AT - 5 ))
  killed_at=$(date -u +%H:%M:%S.%3N)
  docker kill "cf-$core" > /dev/null
  wait "$stream"

  report=$(cat "$tmp")
  rm -f "$tmp"
  gap=$(grep -o '"longest_gap_ms":[0-9.]*' <<<"$report" | cut -d: -f2)
  loss=$(grep -o '"loss_pct":[0-9.]*' <<<"$report" | cut -d: -f2)
  echo "  run $run: killed $core at $killed_at UTC -> longest gap ${gap} ms, loss ${loss}%"
  printf '{"run":%d,"bfd":"%s","src":"%s","dst":"%s","killed":"%s","killed_at":"%s","stream":%s}\n' \
    "$run" "$bfd" "$SRC" "$DST" "$core" "$killed_at" "$report" >> "$OUT"

  docker start "cf-$core" > /dev/null
done
wait_healthy
echo "done: $OUT"
