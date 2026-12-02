# Failover measurement (`scenarios/core-failover.sh`, `scenarios/set-bfd.sh`)

## What
Measures the outage a user sees when the core router carrying their traffic dies without warning.
A test host sends a UDP packet every 10 ms to `web` and counts which ones come back
(`responder stream`). The longest run of missing replies × 10 ms is the outage.

Each run:
1. Wait until the building router has both OSPF neighbours Full, plus 5 s for BFD.
2. Start the stream (60 s by default).
3. After 3 s, read the building's uplink packet counters twice, 2 s apart. The uplink whose counter grows
   faster carries the stream. ECMP chose it, so it has to be measured.
4. At 10 s, `docker kill` that core.
5. When the stream ends, record the longest gap and the loss, restart the core, repeat.

Results: one JSON line per run in `results/core-failover-<time>.jsonl`.

## Why
- Every building has two uplinks so that losing a core is survivable. This shows *how* survivable, in ms.
- `docker kill` instead of `docker stop`: a stopped FRR can say goodbye to its neighbours; a killed one
  can't. And in this lab the neighbours' links stay up, because they hang off a Docker bridge, not the
  dead router. That is the silent-failure case BFD exists for.
- `set-bfd.sh off` reproduces the network without BFD, so the two numbers can be compared. Expected:
  roughly 0.3 s with BFD (3 × 100 ms), up to 40 s without (OSPF's dead interval).

## Break it
- Kill the core the stream is *not* using (swap the `if` in the script): gap ≈ 0. That's ECMP, and it's
  why the script measures the path first.
- `KILL_AT=3`: the path check needs 5 s, so the script would kill before it knows the path.

## Debug it
- "did not get back to 2 Full OSPF neighbours": `docker logs cf-<core>`, then
  `docker exec cf-hostel vtysh -c 'show ip ospf neighbor'`.
- Gap with BFD on is much larger than ~300 ms: is BFD up before the kill?
  `docker exec cf-hostel vtysh -c 'show bfd peers brief'`. Compare `killed_at` with the
  `AdjChg ... Full -> Deleted` time in `docker logs cf-hostel`.
- Gap is 0 every run: was the right core killed? Check the `killed` field against the uplink counters.
