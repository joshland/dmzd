---
id: Q-HA-43
title: "The failover path runs inside keepalive-dmzd and the kernel, not in started tools"
status: decided
raised: 2026-12-04
decided: 2026-12-04
decider: owner
blocks: []
spec: [docs/spec/ha-elector.md, docs/spec/shared-wan.md]
related: [Q-HA-40, Q-HA-42]
superseded_by:
---

# Q-HA-43: The failover path runs inside keepalive-dmzd and the kernel, not in started tools

Decision: Direction: the critical path of a failover is done in-process by keepalive-dmzd with netlink and raw sockets; any unavoidable external call-out is a compiled binary (Go, or Zig where it matters), never a shell script.

## Question

`notify.sh` and `wan.sh` start dozens of processes during a takeover (`ip`, `awk`, `logger`, `date`, `arping`, `resolvectl`, `sysctl`). Every start costs milliseconds (bash 1.5 to 5 ms and more, a Go binary 1 to 3 ms, C or Zig 0.1 to 1 ms) and adds variables the owner cannot see. Where should the critical path live?

## Decision

Owner (2026-12-04), verbatim: "The failover process is highly latency sensitive. The millisecond of startup are hidden costs and may involve more variables that I want to have. If keepalive-dmzd can handle this all internally, that is suitable. IF we need to support external call-outs, then the commands themselves must be rewritten into go or zig. Go is good, but even it has a 1-3ms startup time. I want to shift all latency away from tools and services to the kernel and tcpstack wherever possible."

Earlier the same day: "For these timing sensitive situations, speed is everything" and "Go has improvements, but it's best for things we don't have to _start_".

What it means:

1. **In-process first.** keepalive-dmzd (the elector host layer) performs the takeover itself: the VIPs, the macvlan, the address, the route and the neighbour entry through netlink; the gratuitous ARPs, the gateway ARP request and the gateway pings through raw sockets on its own timer; no fork on the path.
2. **Call-outs are compiled.** Where something must be executed (keepalived's notify while keepalived is the elector, dhcpcd, conntrackd), the thing started on the critical path is a compiled binary: Go for the logic that is not startup bound, Zig for the startup-bound helper. The shell scripts stay only as the keepalived interop fallback and for anything off the critical path.
3. **Measure first.** The R-HA-48 timeline (2.1.5) is the instrument; each step that moves is moved against its measured cost, and the measurement after is kept.
4. **Kernel and tcp stack carry the rest.** Learning of the shared MAC, the neighbour table, conntrack and the route are the kernel's: the design puts the information there before the traffic needs it (R-SW-47, R-HA-49) instead of waiting for a tool to ask.

## Actions

- [ ] A spec section in ha-elector.md for the in-process takeover host (netlink, raw ARP and ICMP) with requirement ids, once the first field timeline is read.
- [ ] Fold the pivot's address, route, neighbour and ARP steps into the guard or the elector host (Go, no fork); the first target is the step that the R-HA-48 timeline shows costing most.
- [ ] A small compiled notify and a compiled `wan` helper for the keepalived fallback if the timeline shows the exec cost matters there.
- [ ] Keep `tests/elector/lab.py` as the referee: the takeover time must not get worse.
