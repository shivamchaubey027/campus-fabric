# Campus Fabric

A campus network that is compiled from one YAML security policy, runs as 18 containers on a laptop, proves it
matches the policy with real packets, and is attacked, monitored and defended on purpose.

```
intent/campus.yaml ──fabricctl compile──► router + firewall configs ──docker compose──► live lab
     (policy)          (Go compiler)         (FRR, nftables, ulogd,      9 routers, 7 hosts,
                                              Suricata, compose file)    collector, IDS sensor
```

- **Topology:** 2 ISPs → 2 border routers (eBGP, NAT, anti-spoofing) → 2 core routers (OSPF + BFD, ECMP) →
  3 building routers (zone firewalls) → student, staff, IoT and server segments.
- **Policy:** default deny between zones; one YAML line per allowed flow (e.g. IoT may reach servers only on
  MQTT tcp/8883). Every building router enforces the whole policy, so a flow is checked where it enters and
  again where it leaves.
- **Design doc:** [RFC-0001](docs/RFC-0001-campus-fabric.md): goals, decisions with alternatives, results.

## What was measured

| Claim | Result | Command | Raw data |
|---|---|---|---|
| The network does exactly what the policy says | **252/252** host × host × port cells match | `make probe` | `results/probe-12.jsonl` |
| Silent core-router failure, BFD on vs off | **~1.1 s** outage (1.10–1.17 s) vs **~34 s** (32.8–35.3 s), 3 runs each | `make failover`, `scenarios/set-bfd.sh off` | `results/core-failover-0{2,3}.jsonl`, RFC §16 |
| Rogue OSPF router on a core link | auth off: traffic hijacked (probe 250/252); auth on (HMAC-SHA-256): rejected, 252/252 | `scenarios/rogue/` + `make probe` | `results/probe-{09,10,11}.jsonl`, [RFC §16](docs/RFC-0001-campus-fabric.md) |
| BGP prefix hijack from an ISP | inbound prefix filter on: rejected; permit-all: accepted and spread to border2; filter back: rejected | vtysh, [RFC §16](docs/RFC-0001-campus-fabric.md) | RFC §16 |
| Internal port scan detected | **0.12–0.13 s** from scan start (3 sources), **1–4 ms** from first denied packet to alert, **1 alert per scan** | `make scan` | `results/scan-03.jsonl` |
| Edge IDS (Suricata) | 4 rules (attack-tool user-agent, C2 DNS lookup, outbound SMB, outbound SYN sweep): **12/12** alerts in 0.15–0.38 s | `make ids-check` | `results/ids-0{5,6,7}.jsonl` |
| Incident drill: compromised IoT camera | detected in 0.14 s; contained by a reviewed intent change applied in place in 1.24 s (no router restart); probe 252/252 with the camera cut off (1/72 → 0/72 paths) | [INC-0001](docs/incidents/INC-0001-hostel-iot.md) | `results/drill.log` |

## Detection and response

```
router nft drop ─► NFLOG ─► ulogd ─JSON/UDP over the management network─► collector ─► rules ─► alerts
border1 campus links ─► Suricata (before NAT, so alerts name the real host) ─► eve.json ─┘
```
- **Collector** (`cmd/collector`, a small SIEM): normalises firewall and IDS events into one store, runs the
  rules in `internal/detect` (internal scan, OSPF from a user port, quarantine violation, IDS pass-through),
  one alert per source per cooldown. The prober is an authorised scanner: `make probe` opens a maintenance window.
- **Containment** is a policy change: `quarantine:` in the intent, reviewed as a diff, applied with
  `make contain` (atomic `nft -f` on every router + conntrack cleanup).
- **Runbooks:** [compromised device](docs/runbooks/compromised-device.md),
  [core router failure](docs/runbooks/core-router-failure.md),
  [rogue routing device](docs/runbooks/rogue-routing-device.md).

## Run it

Needs Linux, Docker with the compose plugin, Go 1.22, ~1.5 GB free RAM.
```sh
openssl rand -hex 32 > secrets/ospf.key   # OSPF authentication key (never committed)
make images                               # router, host, collector, IDS images
make up                                   # compile intent/campus.yaml into lab/ and start; wait ~45 s
make probe                                # 252/252
make scan && make ids-check               # detection
make alerts                               # follow the collector
make test                                 # unit tests
make down
```

## Known limits (tested or reasoned, see RFC section 15 and the incident report)
- A scan slower than 10 targets per 60 s is not detected (unit test `TestSlowScanEscapesTheWindow`).
- Quarantine works on routers; traffic inside one segment needs switch-level isolation (the lab has no switches).
- Firewall events travel over UDP: lost if the collector is down.
- Only the primary internet exit (border1) has an IDS sensor; east-west traffic is not inspected.
- Lab hosts are test responders, not real services.

## Layout
| Path | What |
|---|---|
| `intent/campus.yaml` | The policy: the only file you edit |
| `cmd/fabricctl` | Compiler, planner, prober |
| `internal/{intent,plan,render,probe,detect}` | Parsing + validation, addressing, config renderers, prober, detection rules |
| `cmd/collector`, `detection/suricata/` | Collector and IDS rules |
| `scenarios/` | Failure, attack and drill scripts |
| `docs/` | RFC, incident report, runbooks |
