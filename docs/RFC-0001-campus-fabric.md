# RFC-0001: Campus Fabric — an intent-driven campus network that proves itself and defends itself

Status: draft, revision 2 · Author: Shivam Chaubey

Revision 2: re-aimed the milestones at security operations work (detection, incident response, routing
security, change integrity). The model-based verifier and the Prometheus/Grafana telemetry moved to future
work. Added section 14 with the results and findings from the first lab run.

## 1. Summary

Campus Fabric is a small but realistic university network that runs on one laptop. Routers are real routing
software (FRR) in Docker containers; links are Docker networks; users are small test containers in their
segments. The whole network is described in one YAML file (the *intent*). A Go tool compiles that file into
router and firewall configs. The lab then proves the running network does what the file says (who can reach
whom, on which ports), measures what happens when links, ISPs or routers fail, and shows how attacks inside
the campus are blocked, detected and responded to.

The point is not the routers. The point is the loop that real campus security and network teams run every day:
**describe what you want → generate configs → deploy → prove it → detect attacks → respond → catch unauthorised change.**

## 2. Why this project (the gap it closes)

My current work is backend and data (Go, Postgres, queues, reconciliation, idempotency) plus two infra
projects (K8s autoscaler, Terraform DR). There is no networking or security work.

The target is security operations and engineering for a university campus: a network of hostels, academic
departments, administration, research/HPC and a growing number of IoT devices, run by a central computer
centre. Those teams spend their time on segmentation and firewalls, detection and logging, incident response,
and safe change. This project builds a working model of that environment and puts my existing strengths
(a Go control loop, reconciliation, automation, measurement) on their problems.

## 3. Goals and non-goals

Goals:
1. **Single source of truth.** One intent file is the only place anyone edits. Every config is generated from it.
2. **Proven policy.** A prober sends real packets from every host to every zone on every policy port and
   compares the result matrix with the intent.
3. **Measured failure behaviour.** Silent link loss, ISP outage, router crash, with numbers (outage in ms,
   packets lost), with and without BFD.
4. **Routing security.** Route leak, prefix hijack and rogue OSPF router: each shown working without the
   control and blocked with it.
5. **Detection.** An IDS on the internet edge, firewall drop logs collected in one place, and at least one
   detection rule (scan / lateral movement) that fires on a real attack in the lab.
6. **Incident response.** A scripted "compromised IoT device" drill: detected, contained by an intent change,
   and written up as a root-cause analysis plus runbook.
7. **Change integrity (drift).** Someone edits a router by hand → reported within one cycle, with the diff.
8. Everything in the README was run, with the command that produced each number.

Future work (moved out of scope in revision 2):
- A model-based verifier that computes reachability from FIBs + nft rules without sending packets
  (Batfish-style), and "verify before apply".
- Prometheus + Grafana telemetry.
- True routing separation (VRF-lite / EVPN), IPv6, layer 2 controls (802.1X / NAC).

Non-goals (stated limits):
- No layer 2 features (VLAN tagging, spanning tree, 802.1X). Each segment is one Docker bridge.
- Traffic inside one segment never crosses a router, so it cannot be filtered here (needs client isolation).
- Laptop veth links: timing numbers show relative behaviour (BFD vs no BFD), not hardware line rate.
- IPv4 only.
- Identity (IAM/SSO/MFA/PAM) and endpoint security (EDR) are not modelled; the lab covers the network layer.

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
| Zero Trust (network part) | Network location grants nothing; every flow is explicitly allowed | Which parts of this design are Zero Trust, and which are not (no identity)? |
| Anti-spoofing, BCP 38 | Drop impossible sources at the edge | Which packets does the border drop and why? |
| IDS vs IPS | Watch and alert vs sit inline and block | Why put the IDS on the border link and not on every building? |
| Centralised logging / SIEM | Collect → parse → correlate → alert | What makes a good detection rule? How do you keep false positives down? |
| Lateral movement (MITRE ATT&CK) | An attacker moving from one compromised host to others | How does segmentation limit it, and how would you see it in the logs? |
| Incident response (NIST SP 800-61) | Prepare → detect/analyse → contain/eradicate/recover → lessons learned | Walk through the compromised-IoT drill in these steps. |
| Intent-based networking | Desired state → generated config → verification | How is this the same idea as Kubernetes reconciliation? |

Reading (short, all real): the FRR docs for OSPF, BGP and BFD; the nftables wiki ("Quick reference");
RFC 5880 (BFD) sections 1–6; RFC 2827 (BCP 38) abstract; NIST SP 800-61 (incident handling) sections 2–3;
MITRE ATT&CK tactics "Discovery" and "Lateral Movement"; the Suricata user guide (quickstart and rules).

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
  live network ──► fabricctl probe    real packets: every host × zone × port → matrix → diff vs intent
               ──► IDS (border link)  alerts on attack traffic at the internet edge
               ──► log collector      firewall drops ("cf-deny") + IDS alerts in one place
               ──► detection rules    scan / lateral-movement alert from the collected logs
               ──► fabricctl watch    drift: running config vs generated config, every N seconds
               ──► scenarios/*.sh     break or attack something, measure, restore
               ──► runbooks/*.md      what an operator does when each alert fires
```

## 7. Design decisions

Each: choice, the alternative, why, and what it costs.

1. **Plain Docker networks over containerlab.** Containerlab needs root; this laptop's sudo needs a password,
   and plain Docker works for the whole demo. Cost: Docker names interfaces eth0..N in no fixed order, so a
   start script renames them after their peer from `links.map`.
2. **Prove policy with real packets first; model-based verification later.** (Revision 2.) A prober that
   sends real traffic is small, fully explainable and catches every class of bug the lab can have. Cost: it
   needs the lab running, and it cannot explain *why* a cell is wrong. The model-based verifier (FIB walk +
   rule evaluation, Batfish-style; Batfish itself needs ~4 GB, the laptop has ~1 GB free) is future work.
3. **Zone firewall on every building router (both ends) over one central firewall.** A central firewall
   is a bottleneck and a single point of failure; checking at both ends means one bad building config cannot
   open another building. Cost: the same rules on every building router; generation keeps them identical.
4. **nftables over VRFs for segmentation.** Easier to read, break and verify. Cost: segments
   share one routing table; true routing separation (VRF-lite / EVPN) is listed as future work.
5. **Per-border /25 + NAT on the ISP-facing interface only.** Return traffic lands on the border that
   holds the conntrack entry. Cost: when an ISP fails, open connections through it break (NAT state is
   not synced); measured and documented in the ISP-outage scenario.
6. **Real BFD timers (100 ms × 3) and FRR's default OSPF timers (10/40 s).** Shows the actual reason
   campuses run BFD. `bfd: false` in the intent reproduces the slow case for comparison.
7. **IDS at the internet edge only, not on every building.** (Revision 2.) The edge is where untrusted
   traffic enters, and one IDS fits the laptop's RAM. East-west traffic between buildings is covered by the
   zone firewall's drop logs instead. Cost: allowed east-west traffic is not inspected for content.
8. **Containment through the intent, not by hand.** (Revision 2.) During an incident the operator blocks
   a host by changing the intent and recompiling, so the emergency change is reviewed, versioned and
   reversible, and drift detection stays quiet. Cost: slower than a one-line manual block; measured in the drill.

## 8. Components — what, why, how to break, how to debug

Write one note per component in `docs/components/<name>.md` as you build it, with these four headings.

| Component | What | Break it | Debug it |
|---|---|---|---|
| Intent + validation | YAML schema, rejects bad input (unknown zone, duplicate id) | Typo a zone name | `fabricctl plan`; the error lists every problem |
| Planner | Assigns every address and interface name | Add a 3rd border | Read the error; `fabricctl plan` output |
| FRR renderer | OSPF/BGP/BFD config per role | Remove `next-hop-self` | `vtysh -c "show ip bgp"`: next hop unreachable |
| nft renderer | Zone rules, edge filters, NAT | Swap two zones in a rule | `nft list ruleset`, rule counters, `cf-deny` log |
| Router boot (cf-start) | Rename interfaces, load firewall, start FRR | Wrong IP in links.map | `docker logs cf-<r>` |
| Prober | Real TCP/UDP probes from every host, matrix vs intent | Stop a responder | refused vs timeout tells host vs firewall |
| IDS | Suricata on the border uplink | Disable a rule / send traffic that should alert | IDS alert log; is the interface seeing packets (`tcpdump`)? |
| Log collector | Firewall drops + IDS alerts in one place | Stop the collector | Are new lines arriving? Per-router drop counters vs collected count |
| Detection rules | Scan / lateral-movement alert | Run the attack slower than the threshold | Replay the collected logs against the rule |
| Drift watcher | Running config vs generated | `vtysh` or `nft` edit on a live router | Shows the unified diff and the router |
| Scenarios | Scripted break/attack → measure → restore | (they are the breaking) | Each prints the measured outage or the alert |
| Runbooks | What the on-call operator does per alert | Follow it on a fresh lab | Every step has the exact command |

## 9. Milestones

Each milestone ends with a commit, the component notes, and the "done when" check passing.

| Build | Done when |
|---|---|
| Intent, planner, FRR + nft renderers, images, lab boots | OSPF Full everywhere, BFD up, BGP up, staff→web answers, iot→web times out. **Lab booted; checks partly done (section 14).** |
| Prober (every host × zone × port → matrix vs intent) + failover measurement (**done, section 16**) | Matrix = intent for every cell; table: silent link loss / ISP down / router crash, BFD on vs off, outage ms, 3 runs each |
| Routing security scenarios: route leak, prefix hijack, rogue OSPF router; then OSPF authentication | Each attack shown working without the control and blocked with it. **Done for rogue OSPF and prefix hijack (section 16); route leak not demonstrated.** |
| IDS on the border uplink + firewall drop logs and IDS alerts collected in one place + one detection rule | A port scan from inside the campus raises one alert with source, target and time. **Done (section 15).** |
| Incident-response drill: compromised hostel IoT device scans and tries lateral movement | Detected (detection rule), contained by an intent change, RCA written, 2 runbooks: "building link down", "compromised IoT device". **Done (section 15).** |
| Drift watcher (change integrity) | A hand edit on a live router is reported within one cycle with the diff |
| README, diagrams, demo script, full dry run from a clean machine | Demo runs start to finish in under 10 minutes; every README number links to the command that produced it |

## 10. Measurement plan

- Failover: `responder stream <dst> 53 10ms 30s` from a host while the scenario breaks something at t=10 s.
  Report the longest gap in ms and loss %. Three runs each, report min/median/max. Because of ECMP a flow may
  not cross the broken element; check which path the flow takes (interface counters on both cores) before
  each run and break that one.
- Prober: number of cells; cells equal to intent / total; wall time.
- Detection: time from the first attack packet to the alert; alerts per attack (target: exactly one).
- Drift: time from hand edit to report.
- Every number in the README links to the scenario script and the raw JSON it produced.

## 11. Risks

- RAM: 16 containers fit in ~0.5 GB. An IDS adds a few hundred MB; run one instance on the border only.
- Firewall logging from inside containers: the kernel does not print netfilter log lines from container
  network namespaces by default (`net.netfilter.nf_log_all_netns=0` on the host). Options: set that sysctl on
  the host (needs sudo), or log to an NFLOG group and collect inside the container. **Decided: NFLOG +
  ulogd in each router (no host change, works on any Docker host).**
- Docker interface naming and internal networks: covered by cf-start; test it after every Docker upgrade.
- Timing noise on a laptop: three runs per number; report the spread, not one best run.
- Scope: if time runs short, drop the drift watcher before detection and incident response.

## 12. Open questions

1. Routing security: OSPF authentication (MD5/keychain) on all links, or only show the rogue router succeeding and then
   blocked? Recommendation: turn it on in the intent (`ospf_auth: true`) so it is a one-line change.
2. Detection: which log collector fits ~1 GB of free RAM? Candidates: a plain file collector + a small Go/Python
   detection script (smallest), Loki + Grafana, or Wazuh (closest to a real SIEM, heaviest). Recommendation:
   start with the smallest; name the real-SIEM equivalent of each piece in the README.
   **Decided: a small Go collector (`cmd/collector`, ~2 MB RAM). Production equivalent: Wazuh/Elastic.**
3. Detection: IDS mode: passive IDS (copy of traffic) or inline IPS (can block)? Recommendation: IDS first; show the
   difference by turning one rule into a drop. **Decided: passive IDS (a sensor in the border's network
   namespace sees copies of packets; it cannot block). The IPS demo is not done.**
4. Policy gaps found on the first run (section 14): should servers be allowed outbound updates? Should students
   in different buildings reach each other? Decide, then change the intent, not the configs.

## 13. Starting point

The compiler and the lab (commit `1c36ec8`) came first; this RFC was written against them,
and every later milestone builds on that base.

## 14. First lab run: results and findings

Setup: Ubuntu 26.04, Docker 29.1.3, Docker Compose 2.40.3, FRR 10.2.1.

Results:
- 16/16 containers up (9 routers, 7 hosts). core2 reached OSPF Full with all 6 neighbours (border1, border2,
  core1, eng, hostel, admin), matching its 6 planned links. hostel: BFD up with core1 and core2.
- `responder stream` hostel-students → web, udp/53, 10 ms × 30 s: 3000 sent, 3000 received, 0 % loss.
  This exercises OSPF, the building firewall, border NAT and BGP end to end.
- Same stream with `docker kill cf-core2` at t=10 s: 0 loss, because this flow hashed onto the core1 path in
  both directions (ECMP). hostel logged core2 down (`Full -> Deleted (InactivityTimer)`); FRR reports BFD-down
  through the same event, so the detection time still needs a timed run.
- `docker kill cf-isp1 cf-isp2`: internal flows still answered (students→servers tcp/443, staff→staff tcp/22,
  iot→servers tcp/8883). students→web failed in 0.35 ms with "network is unreachable", and hostel's default
  route was gone: the borders stop originating a default when they lose their upstream.

Lab checks (second pass):
- OSPF Full neighbours: border1 3, border2 3, core1 6, core2 6, eng 2, hostel 2, admin 2, matching the plan
  exactly.
- BFD sessions up: border1 4, border2 4 (3 OSPF links + the eBGP session to their ISP), core1 6, core2 6,
  eng 2, hostel 2, admin 2.
- border1 `show bgp summary`: iBGP to border2 (10.255.0.2) up, 2 prefixes received / 4 sent; eBGP to isp1
  (100.64.0.11) up, 2 received / 2 sent.
- staff→web tcp/443: answered by web in 1.2 ms.
- Not yet checked: iot→web (expected: timeout).

Findings:
1. No script builds the two images; the `docker build` commands are manual. Add `make images` / a script.
2. `docker` access needs the `docker` group and a fresh login; on Ubuntu the compose plugin is a separate
   package (`docker-compose-v2`). Goes in the README setup section.
3. The servers zone cannot open any connection, not even to the internet for updates. Policy decision needed.
4. Students in different buildings cannot reach each other (no students→students rule). Likely intended;
   make it explicit in the intent comments.
5. Router IDs depend on the order of borders/core/buildings in the intent; reordering renumbers routers.
6. Several values live in the planner, not the intent: host `.10`, router `.254`, ISP link pool, ISP loopbacks,
   management prefix, "at most 2 borders". Either move them into the intent or list them in the README.

## 15. Detection and incident drill: results

### Design
```
building/border routers ── nft drop rule ─► NFLOG group 1 ─► ulogd (JSON) ─UDP 5140, mgmt network─┐
border1 campus links (to-core1/2) ─► Suricata (in border1's netns) ─► eve.json ──────────────────────┤
                                                                                                     ▼
                                                    collector: normalise → events.jsonl → rules → alerts.jsonl
```
| Decision | Chosen | Alternatives and why not |
|---|---|---|
| Getting drop logs out of containers | nft `log group 1` (NFLOG) + ulogd inside each router | Host sysctl `nf_log_all_netns=1`: needs root on the host and mixes every container's logs in the host kernel log |
| Transport | JSON over UDP on the management network (users cannot reach it) | TCP/RELP: no loss when the collector is down, but a dead collector can block the sender. Accepted gap |
| Collector / SIEM | Small Go collector: normalise, store, 4 rules, alert | Wazuh/Elastic: real SIEM, ~1-2 GB RAM. Same pipeline shape |
| IDS placement | border1 (primary exit), on the campus-facing links, before NAT | On the ISP link: sees only the NAT address, so alerts cannot name the campus host. border2 (backup exit) is not inspected: a known gap |
| Rules | 4 local Suricata rules (sid 9000001-4) + 3 collector rules | ET Open/Pro feed in production |
| Alert volume | One alert per rule and source per 5 min cooldown | One per packet: the drill's scan would have been 59 alerts |
| Authorised scanner | `make probe` opens a maintenance window; events are stored but rules pause | Without it, the prober's denies (328 per run) would trip the scan rule for its source hosts, and the cooldown they start would hide a real scan right after (reasoned, not measured) |

### Results
- Probe with logging on: **252/252**; 328 deny events from the prober stored during its maintenance window, 0 alerts.
- **Internal port scan (`make scan`, 3 sources):** one alert each, **0.120 / 0.129 / 0.131 s** from scan start;
  **1-4 ms** from the first denied packet to the alert (most of the 0.12 s is nmap starting).
- **Edge IDS (`make ids-check`, 3 runs):** attack-tool user-agent, C2 DNS lookup, outbound SMB, outbound SYN sweep:
  12/12 alerts, all within **0.15-0.38 s** of the traffic being sent.
- **Incident drill** (INC-0001): detect 0.141 s; contain 15 s after the alert (scripted operator); firewall
  applied in place on 5 routers in 1.24 s; probe 252/252 with the camera cut off (its open paths 1/72 → 0/72);
  rebuilt and released, probe 252/252. RCA: `docs/incidents/INC-0001-hostel-iot.md`.
  Runbooks: `docs/runbooks/` (compromised device, core router failure, rogue routing device).

### Findings
1. **NFLOG batching cost ~1 s of detection time.** The kernel queues log messages until 100 packets or 1 s; a
   short scan never fills the queue. Two of three scans alerted ~1.0 s after the first packet. Fix:
   `netlink_qthreshold=1` (flush every packet). **ulogd silently ignored the first attempt** (`qthreshold=1`, a
   key it does not know): an unknown setting should be an error.
2. **ECMP split flows across the sensor's interfaces.** A request can enter on to-core1 and its reply leave on
   to-core2. With one capture group per interface the two halves landed on different threads and the HTTP
   alert came after 12.7 s. Fix: one fanout group (same `cluster-id`) across both links, hashed per flow.
3. **Reset flows were inspected late.** The lab's test servers reset a connection right after the request
   (they never read it). The HTTP alert still took 11-12 s in 2 of 3 runs until the closed-flow timeout was
   lowered to 1 s; then 3/3 runs alerted in ~0.2 s. (Expected ~1 s; the exact Suricata path that made it
   faster was not traced.)
4. **Rule limits (known, tested):** a scan slower than 10 targets per 60 s is not detected
   (`TestSlowScanEscapesTheWindow`); quarantine cannot stop traffic inside one segment (no router in between);
   the OSPF-on-user-port rule is unit-tested only, not yet triggered on the lab.

## 16. Prober and failover, routing attacks: results

### Prober and failover
- `make probe`: **252/252** cells match the intent (22.9 s). A hand edit on hostel (drift) dropped it to 240/252:
  the other building's firewall still blocked the flows (checked at both ends).
- Silent core failure (`docker kill` of the core carrying a 10 ms udp/53 stream, `make failover`):
  BFD **on** 1100–1170 ms outage (6 runs), BFD **off** 35.3 / 32.8 / 34.1 s (3 runs). BFD detects in ~300 ms;
  the rest is OSPF reconverging. Off: detection waits for the 40 s dead interval minus the time since the last hello.
  Raw: `results/core-failover-02.jsonl` (on), `-03.jsonl` (off).

### Rogue OSPF router (config: `scenarios/rogue/`)
- **Run A, auth off, rogue on the hostel–core1 link:** a third router on a point-to-point link broke the
  adjacency (DD sequence mismatches: denial of service, not a hijack). With core1's side of the link down the rogue
  went Full and announced 10.30.30.0/24 at cost 1: hostel routed the server segment to it (metric 11 instead of 30).
  Probe **250/252** (students→servers tcp/443 and iot→servers tcp/8883 timed out). tcpdump on the rogue: the
  student's SYNs arrived and were never answered (blackhole plus metadata capture; forwarding them on would make it
  a man-in-the-middle). `results/probe-10.jsonl`.
- **Run B, `ospf_auth: true` (HMAC-SHA-256 key chain):** the rogue never became a neighbour, the route returned to
  metric 30, probe **252/252** (`results/probe-11.jsonl`).
- **Run C, rogue on a student segment:** blocked twice before auth matters. The passive interface never joins the
  OSPF multicast group (hellos ignored, firewall counter 0); unicast hellos to the router hit the input-chain drop
  (counter 0 → 2).
- Lesson: `docker network disconnect` reported success while the renamed interface on core1 stayed up; packets,
  not tool output, are the evidence.

### BGP prefix hijack
- isp1 announced 8.8.8.0/24. With the inbound filter `ISP1-IN` (default route + web prefix only): **rejected**
  ("Network not in table" on border1).
- Filter removed: still not accepted. FRR discards eBGP routes with no policy at all (RFC 8212,
  `ebgp-requires-policy`). A permit-all route-map (a careless operator): **accepted**, best path, and advertised to
  border2 over iBGP: the hijack spread through the campus. Filter restored + `clear ip bgp 100.64.0.11 in`: rejected.
- Real-world fix beyond filters: RPKI route origin validation.
