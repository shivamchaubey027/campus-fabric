#!/bin/sh
# Incident drill: a hostel IoT camera is compromised and starts looking for other machines (lateral movement).
#   scenarios/iot-compromise.sh attack    the camera scans every campus host on 12 common ports; waits for the alert
#   scenarios/iot-compromise.sh triage    what the collector knows about the camera: targets, ports, sensors, times
# Containment, eradication and recovery are operator steps: docs/runbooks/compromised-device.md.
set -eu
cd "$(dirname "$0")/.."
host=hostel-iot
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "cf-$host")
case "${1:-}" in
attack)
  echo "$(date -u +%H:%M:%S.%3N) attack: $host ($ip) scans the campus"
  scenarios/scan.sh "$host"
  ;;
triage)
  python3 - "$ip" lab/logs/events.jsonl lab/logs/alerts.jsonl <<'PY'
import json, sys, collections
ip, events, alerts = sys.argv[1:]
ev = [e for e in map(json.loads, open(events)) if e["src"] == ip]
al = [a for a in map(json.loads, open(alerts)) if a["src"] == ip]
if not ev:
    sys.exit(f"no events from {ip}")
print(f"source {ip}: {len(ev)} events, {ev[0]['time']} -> {ev[-1]['time']}")
print("  by rule:   ", dict(collections.Counter(e["rule"] for e in ev)))
print("  by sensor: ", dict(collections.Counter(e["sensor"] for e in ev)))
print("  dst hosts: ", sorted({e["dst"] for e in ev}))
print("  dst ports: ", sorted({e["dport"] for e in ev if e.get("dport")}))
for a in al:
    print(f"  ALERT {a['time']} {a['rule']} [{a['severity']}] {a['summary']}")
PY
  ;;
*)
  echo "usage: $0 attack|triage" >&2; exit 2 ;;
esac
