# RFC-0001: Campus Fabric — an intent-driven campus network that proves itself

Status: draft · Author: Shivam Chaubey

## 1. Summary

Campus Fabric is a small but realistic university network that runs on one laptop. Routers are real routing
software (FRR) in Docker containers; links are Docker networks; users are small test containers in their
segments. The whole network is described in one YAML file (the *intent*). A Go tool compiles that file into
router and firewall configs, then proves the running network actually does what the file says: who can reach
whom, on which ports, and what happens when links, ISPs or routers fail.

The point is not the routers. The point is the loop that real campus teams struggle with:
**describe what you want → generate configs → deploy → prove it → catch drift → measure failures.**

## 2. Why this project (the gap it closes)

My current work is backend and data (Go, Postgres, queues, reconciliation, idempotency) plus two infra
projects (K8s autoscaler, Terraform DR). There is no networking or security work. People who run campus
infrastructure spend their time on routing, segmentation, safe change and outages. This project puts my
existing strengths (a Go control loop, reconciliation, measurement) on their problems.

## 3. Goals and non-goals

Goals:
1. One intent file is the only place anyone edits. Every config is generated from it.
2. A verifier that computes the full reachability matrix (zone × zone × port) from the live network's
   routing tables and firewall rules, compares it with the intent, and agrees with real packets.
3. Drift detection: someone edits a router by hand → reported within one cycle, with the diff.
4. Measured failure behaviour: fiber cut, silent link loss, ISP outage, router crash — with numbers
   (outage in ms, packets lost), with and without BFD.
5. Security scenarios: route leak, prefix hijack, rogue OSPF router, lateral movement between segments —
   each blocked, and each shown to be blocked.
6. Everything in the README was run, with the command that produced each number.

Non-goals (stated limits):
- No layer 2 features (VLAN tagging, spanning tree, 802.1X). Each segment is one Docker bridge.
- Traffic inside one segment never crosses a router, so it cannot be filtered here (needs client isolation).
- Laptop veth links: timing numbers show relative behaviour (BFD vs no BFD), not hardware line rate.
- IPv4 only.

## 4. Concepts to understand before building (and where they show up)

Each item: what it is in one line, and the question you should be able to answer out loud.

| Concept | One line | Answer out loud |
|---|---|---|
| Subnetting, /29 and /24 | Splitting address space into networks | Why does every link get a /29 here and not a /30? (Docker's bridge takes .1) |
| Control plane vs data plane | Routing protocols decide; the kernel forwards | If ospfd crashes, does traffic stop immediately? Why not? |
| OSPF (link-state) | Every router floods its links, everyone runs Dijkstra | What is an adjacency, what is "Full", what is the dead interval? |
| ECMP | Equal-cost paths share traffic | Why does a building have two default next hops? What decides which flow takes which? |
| BFD | Tiny hello packets every 100 ms to detect dead links fast | Why is BFD needed when OSPF has hellos? (40 s dead interval vs ~300 ms) |
| BGP (eBGP / iBGP) | Policy routing between organisations | Why does the campus prefer ISP1? (local-preference) What is next-hop-self for? |
| Route filters | Prefix-lists and route-maps on each BGP session | What is a route leak? What would happen without CAMPUS-OUT? |
| NAT + conntrack | Rewrite source address, remember the flow | Why does each border announce its own /25? (return traffic must hit the border holding the NAT state) |
| Stateful firewall (nftables) | Rules plus connection state | Why is "established,related accept" the first rule? |
| Segmentation / default deny | Zones, explicit allow list | Why filter at both the source and the destination building? |
| Anti-spoofing, BCP 38 | Drop impossible sources at the edge | Which packets does the border drop and why? |
| Intent-based networking | Desired state → generated config → verification | How is this the same idea as Kubernetes reconciliation? |
| Graph reachability | Walk the forwarding tables hop by hop | How do you detect a loop or a blackhole in a FIB walk? |

Reading (short, all real): the FRR docs for OSPF, BGP and BFD; the nftables wiki ("Quick reference");
RFC 5880 (BFD) sections 1–6; RFC 2827 (BCP 38) abstract; the Batfish paper "A General Approach to Network
Configuration Analysis" (NSDI 2015) for the verifier idea.

## 5. Topology

```
                 [web 198.51.100.10]
                        |  "internet" LAN
              isp1 (AS65001) ---- isp2 (AS65002)     <- ISPs peer with each other
                 | eBGP                | eBGP
              border1 ======iBGP====== border2       <- campus AS65100, NAT, edge firewall
                 |   \               /   |
                 |     \  OSPF+BFD  /    |
               core1 ---------------- core2
              /  |  \              /  |  \
           eng  hostel  admin   (each building dual-homed to both cores)
           |  |   |  |    |  |
     students staff students iot  staff servers      <- segments, one test host each
```

Addressing (generated, deterministic):
- Loopbacks `10.255.0.0/24`, campus links `10.0.0.0/16` in /29s, ISP links `100.64.0.0/16`.
- Segments `10.<building id>.<segment id>.0/24`, router `.254`, test host `.10`.
- Public `203.0.113.0/24`: border1 NATs to `.1` and announces `.0/25`; border2 NATs to `.129`, announces `.128/25`.
- Management `172.31.0.0/24`, never routed (out-of-band, like a real campus).

## 6. Architecture

```
intent/campus.yaml
      │  fabricctl compile
      ▼
 plan (every router, link, address, interface name — deterministic)
      │
      ├─► routers/<r>/frr.conf       OSPF, BFD, BGP, filters
      ├─► routers/<r>/nftables.nft   zone firewall (buildings), edge + NAT (borders)
      ├─► routers/<r>/links.map      address → interface name ("to-core1")
      └─► compose.yml                 containers + one internal network per link
      │
      ▼  docker compose up
  live network ──► fabricctl verify   reads FIBs + nft rules → reachability matrix → diff vs intent
               ──► fabricctl probe    real packets for the same matrix → model vs reality
               ──► fabricctl watch    drift: running config vs generated config, every N seconds
               ──► exporter → Prometheus → Grafana   adjacencies, BFD, BGP, drops per policy rule
               ──► scenarios/*.sh     break something, measure, restore
```

## 7. Design decisions

Each: choice, the alternative, why, and what it costs.

1. **Plain Docker networks over containerlab.** Containerlab needs root; this laptop's sudo needs a password,
   and plain Docker works for the whole demo. Cost: Docker names interfaces eth0..N in no fixed order, so a
   start script renames them after their peer from `links.map`.
2. **Own verifier over Batfish.** Batfish's JVM wants ~4 GB; the laptop has ~1 GB free with the lab up.
   An own verifier is also fully explainable. Cost: it only models what this network uses (static/OSPF/BGP
   results as seen in the FIB, the nftables subset we generate). That limit goes in the README.
3. **Verify the live FIB, not the config.** The verifier reads what the kernel will actually do, so it
   catches bugs the config hides (a route that never installed). Cost: it needs the lab running.
4. **Zone firewall on every building router (both ends) over one central firewall.** A central firewall
   is a bottleneck and a single point of failure; checking at both ends means one bad building config cannot
   open another building. Cost: the same rules on every building router; generation keeps them identical.
5. **nftables over VRFs for segmentation.** Easier to read, break and verify. Cost: segments
   share one routing table; true routing separation (VRF-lite / EVPN) is listed as future work.
6. **Per-border /25 + NAT on the ISP-facing interface only.** Return traffic lands on the border that
   holds the conntrack entry. Cost: when an ISP fails, open connections through it break (NAT state is
   not synced); measured and documented in the ISP-outage scenario.
7. **Real BFD timers (100 ms × 3) and FRR's default OSPF timers (10/40 s).** Shows the actual reason
   campuses run BFD. `bfd: false` in the intent reproduces the slow case for comparison.

## 8. Components — what, why, how to break, how to debug

Write one note per component in `docs/components/<name>.md` as you build it, with these four headings.

| Component | What | Break it | Debug it |
|---|---|---|---|
| Intent + validation | YAML schema, rejects bad input (unknown zone, duplicate id) | Typo a zone name | `fabricctl plan`; the error lists every problem |
| Planner | Assigns every address and interface name | Add a 3rd border | Read the error; `fabricctl plan` output |
| FRR renderer | OSPF/BGP/BFD config per role | Remove `next-hop-self` | `vtysh -c "show ip bgp"`: next hop unreachable |
| nft renderer | Zone rules, edge filters, NAT | Swap two zones in a rule | `nft list ruleset`, rule counters, `cf-deny` log |
| Router boot (cf-start) | Rename interfaces, load firewall, start FRR | Wrong IP in links.map | `docker logs cf-<r>` |
| Verifier | FIB walk + rule evaluation → matrix → diff | Add a static route to a blackhole | Verifier names the hop and rule that decided |
| Prober | Real TCP/UDP probes from every host | Stop a responder | refused vs timeout tells host vs firewall |
| Drift watcher | Running config vs generated | `vtysh` edit on a live router | Shows the unified diff and the router |
| Telemetry | Exporter → Prometheus → Grafana | Kill the exporter | Prometheus target page |
| Scenarios | Scripted break → measure → restore | (they are the breaking) | Each prints the measured outage |

## 9. Milestones

Each milestone ends with a commit, the component notes, and the "done when" check passing.

| Build | Done when |
|---|---|
| Intent, planner, FRR + nft renderers, images, lab boots | OSPF Full everywhere, BFD up, BGP up, staff→web answers, iot→web times out |
| Prober: every host × every zone × every probed port, JSON matrix | Matrix printed; every cell matches the intent by hand-check of 10 cells |
| Verifier: read FIB (`ip -j route`) + nft (`nft -j`), walk hops, evaluate rules, diff vs intent, compare with prober | Verifier matrix = intent = prober; a planted bad rule is caught with hop + rule named |
| Drift watcher + "verify before apply" (compile → spin a shadow copy → verify → only then reload live) | A hand edit is reported with a diff; a bad intent change is rejected before it touches the live lab |
| Exporter (Go, reads vtysh JSON + nft counters) + Prometheus + Grafana dashboard | Dashboard shows adjacencies, BFD state, BGP prefixes, drops per policy rule |
| Failure scenarios with measurement (UDP stream at 10 ms) | Table: fiber cut / silent loss / ISP down / router crash, BFD on vs off, outage ms, 3 runs each |
| Security scenarios: route leak, hijack, rogue OSPF router (then OSPF auth), lateral movement | Each attack shown working without the control and blocked with it |
| README, diagram, runbooks, demo script, full dry run from a clean machine state | Demo runs start to finish in under 10 minutes |

## 10. Measurement plan

- Failover: `responder stream <dst> 53 10ms 30s` from a host while the scenario breaks something at t=10 s.
  Report the longest gap in ms and loss %. Three runs each, report min/median/max.
- Verifier: wall time for the full matrix; number of cells; agreement with prober (cells equal / total).
- Drift: time from hand edit to report.
- Every number in the README links to the scenario script and the raw JSON it produced.

## 11. Risks

- RAM: 16 containers fit in ~0.5 GB; Prometheus + Grafana add ~300 MB. Close Chrome tabs for the demo.
- Docker interface naming and internal networks: covered by cf-start; test it after every Docker upgrade.
- Timing noise on a laptop: three runs per number; report the spread, not one best run.

## 12. Open questions

1. Detection: shadow verification — a full second lab (RAM) or verify the compiled config offline with the
   verifier's model only? Recommendation: offline model, because RAM; cost: it cannot catch FRR parsing bugs.
2. Docs: OSPF authentication (MD5/keychain) on all links, or only show the rogue router succeeding and then
   blocked? Recommendation: turn it on in the intent (`ospf_auth: true`) so it is a one-line change.
3. Should the README walk through the first lab build step by step?
   See section 13.

## 13. Starting point

The compiler and the lab (commit `1c36ec8`) came first; this RFC was written against them,
and every later milestone builds on that base.
