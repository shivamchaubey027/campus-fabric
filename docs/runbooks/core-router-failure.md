# Runbook: core router or core link down

**When:** users report a short outage, or a building router logs a neighbour going down
(`Full -> Deleted`, BFD session down). Measured with `make failover`: a silent core failure costs **~1.1 s** of traffic with BFD
on, **~34 s** with BFD off (3 runs each, `make failover`).

## 1. Confirm (2 minutes)
```sh
docker exec cf-<building> vtysh -c "show ip ospf neighbor"    # who is missing? (each building has 2 cores)
docker exec cf-<building> vtysh -c "show bfd peers brief"     # BFD down = the link/router died, not a config change
docker exec cf-<building> vtysh -c "show ip route 0.0.0.0/0"  # default via 1 core instead of 2 = running on one leg
docker logs cf-<building> 2>&1 | grep -iE "bfd|Deleted" | tail
```
- One core missing everywhere → the core router is down. Missing for one building only → that link.
- Traffic should already be flowing on the other core (ECMP). If users are still down, it is not this runbook:
  check the building router itself and its firewall (`make probe`).

## 2. Impact
- With one core gone the campus has **no redundancy left**: the next failure is an outage. Severity: high
  until restored, even though users see nothing.
- Run `make probe`: must still be 252/252 (the policy does not depend on which core carries the traffic).

## 3. Restore
```sh
docker start cf-<core>                                   # lab; real: power / line card / optic / cable
docker exec cf-<core> vtysh -c "show ip ospf neighbor"   # back to 6 Full neighbours
make probe                                               # 252/252
```
Give OSPF ~45 s after a router restart before measuring.

## 4. If BFD is off
Detection falls back to the OSPF dead interval (40 s here): ~34 s of outage instead of ~1.1 s. Check
`bfd: true` in `intent/campus.yaml`; `scenarios/set-bfd.sh on` restores it on the running lab.

## 5. Report
Timeline (from the logs), cause, how long the campus ran without redundancy.
