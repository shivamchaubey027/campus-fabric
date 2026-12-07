# Runbook: rogue routing device (alert `routing-protocol-on-user-port`, or unexpected OSPF neighbour)

**When:** the collector raises `routing-protocol-on-user-port` [high] (an OSPF packet reached a building router
from a user segment), or a router shows an OSPF neighbour that is not in the plan.
Background: a device that speaks OSPF can announce a cheaper path and pull traffic to itself (hijack,
blackhole, man-in-the-middle). Demonstrated and blocked in the lab (`scenarios/rogue/`).

## 1. Which case is it?
| Seen | Meaning | Already blocked by |
|---|---|---|
| Alert from a `seg-*` interface | A laptop/device on a user port is speaking OSPF | Passive interface (router never listens) + firewall input drop |
| Unknown neighbour on a router-to-router link | Something is plugged into a core/building link (wiring closet) | OSPF authentication (HMAC-SHA-256): it cannot become a neighbour without the key |
| Unknown neighbour that **is Full** | It has the key, or auth is off | Nothing: act now |

```sh
docker exec cf-<router> vtysh -c "show ip ospf neighbor"          # compare with: go run ./cmd/fabricctl plan
docker exec cf-<router> vtysh -c "show ip ospf database router"   # an ADV Router not in the plan = injected routes
docker exec cf-<router> nft list chain inet campus input          # input drop counter rising = attempts from users
```

## 2. If a rogue neighbour is Full (routes injected)
1. Look at the damage: `show ip route <prefix>` on a building: a lower metric via an unknown next hop is a hijack.
2. Cut it off: shut the interface it is on (`ip link set <if> down`; real: the switch port), then confirm the
   unknown ADV Router ages out of `show ip ospf database`.
3. `make probe` = 252/252: traffic back on the planned paths.
4. Assume the OSPF key is known to the attacker: generate a new one (`openssl rand -hex 32 > secrets/ospf.key`),
   `make reload` (all routers at once: they must share the key).

## 3. If it is only the alert (attempt from a user port)
The two locks held. Find the device (DHCP log + switch port), treat it as a compromised or misused device:
`docs/runbooks/compromised-device.md`.

## 4. Report
Where it was plugged in, what it announced, how long it was Full (if at all), whether the key was rotated.
