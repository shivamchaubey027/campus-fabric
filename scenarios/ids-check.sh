#!/bin/sh
# Proof for the edge IDS: four kinds of traffic the Suricata sensor on border1 must flag, each timed from
# the moment the traffic is sent to the moment the collector raises the alert.
set -eu
cd "$(dirname "$0")/.."
alerts=lab/logs/alerts.jsonl
web=198.51.100.10
mkdir -p results
out=results/ids-$(date +%Y%m%d-%H%M%S).jsonl
ipof() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
[ -e "$alerts" ] || touch "$alerts"
check() { # <sid> <host> <what> <command...>
  sid=$1 host=$2 what=$3; shift 3
  before=$(wc -l < "$alerts"); t0=$(date +%s.%N)
  docker exec "cf-$host" "$@" > /dev/null 2>&1 || true
  res=$(python3 scenarios/wait-alert.py "$alerts" "$before" "ids:$sid" "$(ipof "cf-$host")" "$t0" 20) || true
  echo "$res" >> "$out"
  echo "$res" | python3 -c "
import json, sys
a = json.load(sys.stdin)
print('  %-34s' % '$what', 'NO ALERT' if 'error' in a else 'alert in {:.3f}s | {}'.format(a['detect_s'], a['summary']))"
}
check 9000001 hostel-students "attack tool (sqlmap user-agent)" curl -s -m 3 -A "sqlmap/1.8#stable" "http://$web/"
check 9000004 hostel-students "DNS lookup of C2 domain" nslookup evil-c2.example "$web"
check 9000002 eng-staff "outbound SMB (tcp/445)" nmap -sS -Pn -n --max-retries 0 -p 445 "$web"
check 9000003 eng-staff "outbound SYN sweep (200 ports)" nmap -sS -Pn -n -T4 --max-retries 0 -p 1-200 "$web"
echo "results written to $out"
