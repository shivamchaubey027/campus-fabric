#!/bin/sh
# Proof: an internal port scan raises ONE alert naming source, targets and time.
# For each scanning host: note the time, nmap every other campus host on 12 common ports, wait for the
# collector's alert for that source. Detection time = alert time - scan start (containers share one clock).
#   scenarios/scan.sh [host ...]      default: hostel-students eng-students eng-staff
#   SLOW=7 scenarios/scan.sh ...      one probe every 7 s: shows the low-and-slow scan the rule cannot see
set -eu
cd "$(dirname "$0")/.."
srcs=${*:-hostel-students eng-students eng-staff}
alerts=lab/logs/alerts.jsonl
mkdir -p results
out=results/scan-$(date +%Y%m%d-%H%M%S).jsonl
ports=21,22,23,25,80,139,443,445,3306,3389,8080,8883
timing="-T4 --max-retries 0"
[ -n "${SLOW:-}" ] && timing="--scan-delay ${SLOW}s --max-retries 0"
ipof() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
campus=$(docker ps --filter label=campus.role=host --format '{{.Names}} {{.Label "campus.zone"}}' | awk '$2 != "internet" {print $1}')
[ -e "$alerts" ] || touch "$alerts"
for src in $srcs; do
  ip=$(ipof "cf-$src")
  targets=""
  for h in $campus; do [ "$h" = "cf-$src" ] || targets="$targets $(ipof "$h")"; done
  before=$(wc -l < "$alerts")
  t0=$(date +%s.%N)
  docker exec "cf-$src" nmap -sS -Pn -n $timing -p "$ports" $targets > /dev/null 2>&1 &
  scan=$!
  limit=60; [ -n "${SLOW:-}" ] && limit=$(( SLOW * 12 * 6 + 30 ))
  res=$(python3 scenarios/wait-alert.py "$alerts" "$before" internal-scan "$ip" "$t0" "$limit") || true
  wait $scan || true
  scan_s=$(python3 -c "import time; print(round(time.time() - $t0, 1))")
  echo "$res" | python3 -c "
import json, sys
a = json.load(sys.stdin); a['scanner'] = '$src'; a['scan_s'] = $scan_s
print(json.dumps(a))" >> "$out"
  echo "$res" | python3 -c "
import json, sys
a = json.load(sys.stdin)
if 'error' in a: print('  $src ($ip): NO ALERT ({}); scan took ${scan_s}s'.format(a['error']))
else: print('  $src ($ip): alert in {:.3f}s | {} | alerts for this scan: {} | scan took ${scan_s}s'.format(a['detect_s'], a['summary'], a['alerts']))"
done
echo "results written to $out"
