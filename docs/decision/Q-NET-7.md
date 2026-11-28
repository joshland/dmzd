---
id: Q-NET-7
title: "A NIC dmzd does not configure but another .network file manages (the Arch installer's DHCP catch-all) holds network-online for 120 s at every boot: what should dmzd do?"
status: decided
raised: 2026-11-27
decided: 2026-11-27
decider: owner
blocks: []
spec: [docs/spec/network.md, docs/spec/shared-wan.md (R-SW-45)]
related: [Q-NET-6]
superseded_by:
---

# Q-NET-7: An unconfigured NIC under a catch-all .network file holds network-online for 120 s

## Question

`systemd-networkd-wait-online` waits for every link networkd manages. A NIC that dmzd's document does not name still gets the first `.network` file that
matches it. On an Arch install that copied the ISO's network config, that file is `/etc/systemd/network/20-ethernet.network`: DHCP on every `en*`,
counted for online. With no DHCP server on that NIC, wait-online runs its full 120 s and fails, and everything ordered `After=network-online.target` waits:
Kea, keepalived and the resolvers.

R-SW-45 caps the wait at 10 s, but only for a shared-WAN pair. A VIP pair and a single box "count their WAN and get no drop-in".

## Context

Rig evidence:
- Run 921 (rig-1, phase E, 2.0.19): hostb's document configures ens18 and ens19. ens20 and ens21 came up under `20-ethernet.network`, and wait-online failed after 120 s (network-online at 135.8 s, E.sysd.online, E.sysd.start.failed).
- Run 912 (rig-sa, Z): sa-b showed the same, with network-online at 136.6 s.

The rig nodes were installed this way. A field unit installed the same way, with a spare port, has the same two-minute boot delay. Nothing in the
output names the cause: the only trace is wait-online's failed unit.

## Options

- **A. dmzd renders a `RequiredForOnline=no` drop-in for every NIC it does not configure** (an `.network` file in front of any catch-all: `[Match] Name=<nic>`, `[Link] RequiredForOnline=no`, nothing else).
  - The NIC stays as it was, and only the online wait ignores it.
  - Needs the hardware list (the NICs present at apply), and changes goldens for examples with spare NICs, if any.
- **B. The 10 s wait-online cap drop-in of R-SW-45 for every topology.**
  - One file, no NIC list.
  - The boot still waits 10 s on every boot with a spare NIC, and a WAN that is truly slow to come up gets only 10 s.
- **C. Leave the network alone; `dmzctl doctor` and the install guide flag a `.network` file outside dmzd's that matches a NIC dmzd does not configure.** The admin removes it.
  - No output change.
- **D. A and C together:** dmzd keeps the boot fast, and doctor names the foreign file so the admin can clean it up.

## Recommendation

D. A box should boot without a two-minute wait for a port nobody uses, which A guarantees. C tells the admin why the file is there and that it is not dmzd's.
B hides the cause and still costs 10 s per boot.

Until it is decided, the rig's boot scan (`tests/rig/sysdscan.py`, ONLINE_LIMIT derived from R-SW-45) holds every topology to the shared-WAN pair's
15 s. That is stricter than the spec says for a VIP pair or a single box, and phase E and Z fail on it.

## Decision

Owner, 2026-11-27: "I think that option A is the best one.  We want dmzd to take firm control of the box and boot speed is a critical factor."

A: dmzd renders a `RequiredForOnline=no` file for every NIC it does not configure, so no foreign `.network` file can hold network-online. No doctor finding (C) is part of the decision.

Owner, 2026-11-27, on the NICs the apply leaves alone because they hold an address: "Interfaces outside of dmzd's control should produce non-fatal errors and a persistent alert."
Built: the apply's non-fatal error and AL-NET-8 (R-NET-13).

## Actions

- [x] R-NET-13 in network.md (2.0.22), with its tests. No golden changes: the files depend on the NICs present, so the apply adds them (renders come from gateway.yml alone).
  A NIC that holds a global address is left alone (the lock-out rule of R-CLI-52), with a non-fatal error at the apply and AL-NET-8 while it stays so.
- [x] The rig's online limit (sysdscan.py, 15 s) now holds every topology by R-NET-13; the rig base keeps `20-ethernet.network` (dmzd's file wins over it).
- [ ] Rig: E and Z boot scans pass `online` on rig 1 and rig SA.
