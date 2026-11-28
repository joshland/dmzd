---
id: Q-HA-35
title: "Does an apply that changes dhcpcd-wan.conf restart the running dhcpcd on the active shared-WAN node, or wait for the next pivot (today)?"
status: decided
raised: 2026-11-27
decided: 2026-11-27
decider: owner
blocks: []
spec: [docs/spec/shared-wan.md (the file table, etc/dmz/dhcpcd-wan.conf; R-SW-6)]
related: [Q-HA-34]
superseded_by:
---

# Q-HA-35: Does an apply that changes dhcpcd-wan.conf restart the running dhcpcd on the active node?

## Question

On a shared-WAN pair, `/etc/dmz/dhcpcd-wan.conf` holds one `whitelist` line per `wan.dhcp_servers` entry. The spec gives the file no handler: "none (read at the next pivot)"
(docs/spec/shared-wan.md, file table; `internal/render/sharedwan.go`, `p.AddFile(paths.DhcpcdConf, ...)` with no Notify). So when an apply changes the
whitelist on the node that holds the WAN, the running dhcpcd keeps the old list until the next pivot. If the old list excludes the server the ISP uses now, the active node
gets no lease and offers no internet until something pivots.

## Context

Rig run 900 (rig-sa, phase W, 2.0.17):

- sa-a still held the failover run's config, after phase G's forced reboot, which has no cleanup job.
- At 14:06:36, that config's keepalived made sa-a MASTER, and the pivot started dhcpcd with that config's whitelist (10.77.9.1).
- At 14:06:45, W's apply rewrote `dhcpcd-wan.conf` for the fake ISP (100.64.77.1) and reloaded keepalived and the guard. sa-a stayed MASTER, so no pivot ran.
- dhcpcd then logged `non whitelisted DHCP packet from 100.64.77.1` for four minutes, and W.SW1 failed: no wan0 address and no lease.
- Every later pivot in the same run worked (W.SW4.back.holder: the address 1.6 s after the trigger).

In the field the same happens when an admin changes `wan.dhcp_servers` on the active node, for example because the ISP moved to another DHCP server and the old pin blocks it.
The change seems applied (`dmzctl apply` succeeds), but it takes effect only at the next failover.

## Options

- **A. Restart dhcpcd when the file changes, on the active node only:** `dhcpcd -x <wan>`, then the pivot's start line (`dhcpcd -b -f ... <wan>`, INIT-REBOOT with the saved lease).
  - The same address comes back within seconds, and the WAN carries no traffic while dhcpcd is down (a few seconds).
  - A new notify in the file table (`restart dhcpcd-wan if active`), and plan.json goldens for the `gateway-ha-shared-wan*` examples.
- **B. Keep today's behaviour, but say so.** The apply prints "dhcpcd-wan.conf changed: takes effect at the next pivot" on the active node, and `dmzctl doctor` reports a running dhcpcd whose config is older than the file.
  - No outage, but the admin has to pivot by hand.
- **C. Pivot standby and back on the active node when the file changes:** the full path, with the takeback and rate-limit rules, so it gives the WAN up to the peer.
  - The heaviest option.

## Recommendation

A. The pin exists to choose which server's offers are accepted, so a changed pin has to act on the node that is asking for a lease. INIT-REBOOT keeps the address, so the cost is
seconds without WAN, only when the pin changes, and only on the node that holds the WAN. The standby reads the file at its next pivot, as today.

## Decision

Owner, 2026-11-27: "option a - if we ahve pinned dhcp servers, we should pivot immediatley because i t may be consequential- we should strongly warn about the consequences and the interruption before applying."

A: when an apply changes `dhcpcd-wan.conf` (in practice, `wan.dhcp_servers`), the active node restarts its dhcpcd at once. Before the apply changes anything, it warns strongly that the WAN will be interrupted on the active node, and why (the new pin set decides whose offers are accepted).

## Actions

- [x] shared-wan.md: the file table's handler and R-SW-46 (2.0.21), with the warning before the apply; tests named there.
- [x] The notify in `internal/render/sharedwan.go`, golden plan.json rows in GOLDEN-CHANGES.md.
- [ ] Rig W SW13 (written in `tests/rig/suite_w.py`, not run yet): the pin changes on both nodes; the holder restarts dhcpcd and has its lease again without a pivot.
