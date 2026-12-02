# Prober (`fabricctl probe`)

## What
Sends real packets from every test host to every other test host on every port the policy mentions, plus
two canaries (tcp/22 and tcp/9999), and compares each result with the intent. With the current intent that
is 7 hosts × 6 destinations × 6 ports = **252 cells**.

Each cell is one of:

| Symbol | Meaning |
|---|---|
| ✓ | the intent allows it, and the right host answered |
| · | the intent denies it, and it never reached the host |
| ✗ | the network disagrees with the intent (printed below the matrix with the reason) |

Exit code: 0 when every cell matches, 1 when any cell disagrees, 2 when the lab can't be reached.

## Why
The configs are generated from the intent, but "generated correctly" is not the same as "the network does
it". A rule can be generated and never loaded, a route can be missing, a firewall can have a hole. Real
packets are the ground truth. This is the cheapest version of the RFC's "prove it" goal; a model-based
verifier is future work (RFC section 3).

How the expected answer is worked out (`internal/probe/probe.go`, `Expected`):
1. Anything that starts on the internet: deny (the campus is behind NAT, nothing may start from outside).
2. Same segment: allow (no router in between, so nothing can filter it).
3. Otherwise: whatever `policy:` in the intent says for (source zone, destination zone, port).

How the real answer is read: `docker exec cf-<src> responder probe <proto> <ip> <port>` prints one JSON line.
- `answered`: a host replied. It must be the destination host (checked by name), or it's a mismatch.
- `refused`: the packet reached the host but nothing listened. That still counts as "reached", because a
  firewall did not drop it.
- `timeout`: dropped on the way: the firewall's default deny.
- `error`: e.g. "network is unreachable": no route at all.

## Break it
- Add a hole by hand: `docker exec cf-hostel nft insert rule inet campus forward ip saddr 10.20.40.0/24 accept`,
  then `make probe`. The iot → internet and iot → other zones cells turn ✗. This is drift (a hand edit), caught
  by its effect. Undo with `docker restart cf-hostel`: the boot script reloads the generated ruleset, which
  deletes the whole table first.
- Stop a responder: `docker exec cf-admin-servers pkill responder`. Allowed cells to admin-servers become
  ✗ with `refused`/`timeout`. That shows the difference between "host problem" and "firewall problem".

## Debug it
- `fabricctl probe` says it cannot run probes: the lab is down, or this shell has no docker access
  (`id -nG` must show `docker`).
- One ✗ cell: rerun that probe by hand, e.g.
  `docker exec cf-hostel-iot responder probe tcp 198.51.100.10 443`, then look at the counters on both
  building routers: `docker exec cf-hostel nft list chain inet campus forward`.
- Every cell to one host is ✗: is that host's container up, and does it have its default route?
  `docker exec cf-admin-servers ip route`.
