"""Wait for the first new alert matching a rule and source; print it with the detection time.

usage: wait-alert.py <alerts.jsonl> <lines already there> <rule> <src ip> <start unix time> [timeout s]
Prints one JSON object: the alert plus detect_s (alert time - start) and alerts (how many matched, after
a 3 s settle, to check "one attack, one alert"). Exit 1 if nothing arrived in time.
"""
import json, sys, time
from datetime import datetime, timezone

path, before, rule, src, t0 = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], float(sys.argv[5])
timeout = float(sys.argv[6]) if len(sys.argv) > 6 else 60

def ts(s):  # Go RFC 3339 with nanoseconds -> unix seconds
    s = s.rstrip("Z")
    whole, _, frac = s.partition(".")
    t = datetime.fromisoformat(whole).replace(tzinfo=timezone.utc).timestamp()
    return t + (float("0." + frac) if frac else 0)

def matches():
    with open(path) as f:
        lines = f.read().splitlines()[before:]
    return [a for a in map(json.loads, lines) if a["rule"] == rule and a["src"] == src]

deadline = time.time() + timeout
while time.time() < deadline:
    m = matches()
    if m:
        time.sleep(3)
        a = m[0]
        a["detect_s"] = round(ts(a["time"]) - t0, 3)
        a["first_event_s"] = round(ts(a["first_seen"]) - t0, 3)
        a["alerts"] = len(matches())
        print(json.dumps(a))
        sys.exit(0)
    time.sleep(0.05)
print(json.dumps({"rule": rule, "src": src, "error": "no alert within %ss" % timeout}))
sys.exit(1)
