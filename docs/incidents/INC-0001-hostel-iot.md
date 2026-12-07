# INC-0001: compromised hostel IoT camera scans the campus (drill)

> **This was a drill on the lab, not a real incident.** The "compromise" was simulated: `nmap` ran on the
> camera container. Everything after that (detection, triage, containment, verification, recovery) is real
> lab output. Raw log: `results/drill.log`. Times are UTC (IST = UTC + 5:30).

| | |
|---|---|
| Severity | High (a device inside the campus actively looking for other machines) |
| Detected by | Collector rule `internal-scan` (firewall drop logs from the hostel router) |
| Time to detect | 0.141 s from the start of the scan; 3 ms from the first denied packet |
| Time to contain | 15 s from the alert (drill operator, scripted; a person on call would take minutes) |
| Blast radius | 1 of 72 paths that involve the camera was open: MQTT to the server segment (tcp/8883) |
| Status | Closed: camera rebuilt, quarantine lifted, policy re-verified 252/252 |

## Timeline

| UTC | Phase | What happened | Evidence |
|---|---|---|---|
| 21:42:28.253 | Attack | hostel-iot (10.20.40.10) starts `nmap -sS` on 12 ports against every campus host | drill log |
| 21:42:28.601 | Detection | First denied packet logged by the hostel router (`cf-deny`) | `lab/logs/events.jsonl` |
| 21:42:28.604 | Detection | Alert `internal-scan` [high]: 10 distinct denied host:port targets in 0 s. One alert for the whole scan | `lab/logs/alerts.jsonl` |
| 21:42:31 | Triage | All drops seen by one sensor (hostel). Targets: every campus segment + the internet host. conntrack shows the camera has open/recent flows to the MQTT broker 10.30.30.10:8883, the one path its policy allows | `iot-compromise.sh triage` |
| 21:42:42.271 | Containment | Change to `intent/campus.yaml`: `quarantine: [10.20.40.10/32]`, reviewed as a diff | `git diff` in drill log |
| 21:42:43.7 | Containment | `make contain`: firewall reloaded in place on all 5 filtering routers in 1.24 s, no router restarted, routing untouched. conntrack entries for the camera deleted on hostel (1) and admin (1) | drill log |
| 21:42:53 | Verification | `make probe`: **252/252** against the new intent. Camera paths reached: before 1 of 72, after 0 of 72 (iot→servers tcp/8883 was "allow, answered", now "deny, timeout"). Nothing else changed | `results/probe-14.jsonl` |
| 21:43:17 | Verification | Camera tries MQTT again: `filtered`. Collector raises `quarantine-violation` [low]: the device is still active, so it really is compromised | collector log |
| 21:43:31 | Eradication | Camera rebuilt from a clean image (container recreated) | drill log |
| 21:43:32 | Recovery | Quarantine entry removed (reviewed change), `make contain` (0.53 s) | drill log |
| 21:44:00 | Recovery | `make probe`: **252/252** against the normal policy. Incident closed | `results/probe-*.jsonl` |

## What went well
- **Segmentation limited the damage before anyone acted.** Default deny meant 71 of the camera's 72 paths were
  already closed; the scan mostly produced drops, and drops are exactly what the collector watches.
- **One alert, not one per packet.** The scan produced 59 drop events (59 distinct host:port targets) and one `internal-scan` alert (window + cooldown).
- **Containment was a policy change, not a hand edit.** The quarantine is one reviewed line in the intent; the
  same file is the record of what was done and when it was undone. No router config was touched by hand.
- **Verification proved both halves:** the camera is cut off, and nothing else on the campus changed (252/252).

## Root cause (5 whys)
1. Why did the camera scan the campus? It was compromised (simulated). In real life the usual causes are a
   default password, an unpatched firmware bug, or a management port exposed to the hostel network.
2. Why could a compromised camera reach anything at all? The policy lets every IoT device open MQTT to the
   whole server segment (`iot -> servers tcp/8883`), not to one broker address.
3. Why is the rule that wide? The intent only knows zones, not individual services: "servers" is a /24.
4. Why does that matter? The broker becomes the next target: a camera that can speak MQTT to it can try
   broker exploits or weak broker credentials, and nothing inspects that flow (no IDS on east-west traffic).
5. Why was there no inspection? The only sensor sits at the internet edge (a design choice: RAM budget).

**Root cause:** the one allowed IoT path is broader than the device needs, and it is the one path nobody inspects.
(Not "the camera got hacked": devices will get hacked; the design decides how far they get.)

## Gaps found
| # | Gap | Impact |
|---|---|---|
| 1 | Quarantine works on routers only. Devices in the same segment (other cameras in seg-iot) can still reach the compromised one | Need switch-level isolation (port shutdown, 802.1X/NAC VLAN change); the lab has no switches |
| 2 | `iot -> servers tcp/8883` allows the whole server /24 | Over-broad; should be the broker's address only |
| 3 | A low-and-slow scan (one probe every 7 s) never reaches 10 targets in 60 s and is not detected | Shown by unit test `TestSlowScanEscapesTheWindow`; needs a longer-window rule or hunting |
| 4 | Firewall events travel over UDP: if the collector is down, events are lost, silently | Production: TCP/RELP, or a local buffer on each router |
| 5 | The prober's own denies are stored with real events (rules pause during its maintenance window, but triage still sees them) | Tag events from maintenance windows |

## Action items
| Action | Owner | Status |
|---|---|---|
| Narrow the IoT rule to the broker's address (intent supports zones only: add host-level destinations) | Network | Open |
| Add switch-port isolation to the compromised-device runbook (manual step on a real campus) | On call | Done in runbook |
| Add a 15-minute "slow scan" rule (5+ distinct targets in 15 min) next to the fast one | Detection | Open |
| Ship firewall events over TCP or buffer locally | Detection | Open |
| Report: a confirmed compromise of a campus device goes to CERT-In within 6 hours | IR lead | In runbook |
