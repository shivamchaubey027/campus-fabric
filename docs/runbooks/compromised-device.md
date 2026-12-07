# Runbook: compromised campus device (alert `internal-scan` or IDS high)

**When:** the collector raises `internal-scan` [high], or an IDS alert [high] names a campus address.
**Goal:** stop the device from reaching anything, without breaking anyone else, and keep the evidence.
Used in the drill INC-0001 (`docs/incidents/INC-0001-hostel-iot.md`).

## 1. Triage (first 5 minutes): is it real, how big, who is it?
```sh
docker logs cf-collector | grep ALERT | tail          # the alert: source, first seen, sensors
scenarios/iot-compromise.sh triage                    # (lab) every event from the source: targets, ports, times
go run ./cmd/fabricctl plan | grep <ip>               # which device and segment owns the address
docker exec cf-<building> conntrack -L -s <ip>         # what it is connected to right now
```
- **Real or noise?** Check for an open maintenance window (`lab/logs/maintenance`), a known scanner (the prober,
  a vulnerability scanner), or a broken app retrying one port (one target, many times: not a scan).
- **Allowed paths?** Any `conntrack` entry is a path the policy allows: that is where the attacker goes next.
- **Who?** Real campus: DHCP log (MAC → IP at that time) + switch port + NAC/802.1X login → device owner.

## 2. Preserve evidence (before changing anything)
```sh
cp lab/logs/events.jsonl lab/logs/alerts.jsonl results/      # copy logs; note time and who copied them
docker exec cf-<building> conntrack -L -s <ip> > results/conntrack-<ip>.txt
```
Real campus: also a packet capture on the device's port and, if possible, a disk/memory image of the device.

## 3. Contain: a reviewed policy change, never a hand edit
```sh
# intent/campus.yaml
quarantine:
  - <ip>/32          # INC-<date>: <one line why>
git diff intent/campus.yaml          # second person reviews the diff
make contain                         # nft reload in place on every router + delete the device's conntrack entries
```
- `make contain` does not restart routers: routing is untouched. (`make reload` would restart them: 45 s of
  reconvergence, so never use it for containment.)
- **Same segment is not covered:** routers never see traffic inside one segment. Real campus: shut the switch
  port or move the port to a quarantine VLAN (802.1X/NAC).

## 4. Verify
```sh
make probe       # must be 252/252 against the NEW intent: device cut off, everything else unchanged
make alerts      # a `quarantine-violation` alert means the device is still active
```

## 5. Eradicate and recover
1. Rebuild the device from a clean image / reflash firmware; change its credentials; patch.
   (Lab: `cd lab && docker compose up -d --force-recreate <host>`.)
2. Remove the quarantine line (reviewed change), `make contain`, `make probe` = 252/252 against the normal policy.
3. Watch the source for 24 h (`make alerts`).

## 6. Report
- Write the incident (template: INC-0001): timeline, root cause (5 whys), gaps, action items.
- **CERT-In:** a confirmed compromise of an institute system is reportable **within 6 hours** of noticing it.
- Keep the logs: CERT-In requires ICT logs for **180 days**.
