---
id: Q-CLI-21
title: "dmzctl takeover: the admin names the WAN and the LAN, and the takeover writes node.yml and disables every other source of network configuration"
status: decided
raised: 2026-12-05
decided: 2026-12-05
decider: owner
blocks: [R-CLI-70]
spec: [spec/cli.md, spec/config.md]
related: [Q-CFG-11, Q-CLI-16, Q-CLI-18, Q-FED-4]
superseded_by:
---

# Q-CLI-21: dmzctl takeover: the admin names the WAN and the LAN, and the takeover writes node.yml and disables every other source of network configuration

Decision: Options 1, 2 and 3 accepted: WAN and LAN named, never inferred; the takeover writes node.yml and a minimal dmzd.yml; every other network configuration source is disabled.

## Question

Field report, owner, 2026-12-05 (a new unit, Arch, three NICs ens18, ens19, ens20, internet reached on the LAN-side ens19, `dmzd-setup-arch.sh --testing`), verbatim:

"a dmzctl command that will take over the local interfaces, allowing me to set interface addresses and comprehensively disable other sources of network configuration. I thought that "dmzctl takeover" or "dmzctl host takeover" would accomplish this. It assumed that default gateway follows WAN address, which is wrong. Failures: everything still writes gateway.yml; all of the documentation still says gateway.yml"

## Context

- `pickWAN` (internal/ctl/fasttakeover/fasttakeover.go:77, R-CLI-70) takes the NIC of the default route as the WAN and offers only the other NICs as the management LAN; naming the WAN NIC as `--lan` is refused. There is no `--wan`. A box that reaches the internet through its future LAN NIC (a lab, a staged unit, an upstream on the LAN side) cannot be set up.
- `host adopt` (internal/ctl/host/discover.go `MakeDraft`) makes the same assumption.
- `--write` is a flag of `host adopt` only; `host takeover` does not write a configuration.
- The takeover's suppression table (internal/ctl/host/suppress.go) covers NetworkManager, connman, wicd, firewall managers, resolvers, DHCP servers and time daemons. `netctl` is only a FIX row; `dhcpcd` is not in it; a `--keep` exists for units only.
- Every tool writes and every guide names `gateway.yml`. Q-CFG-11 decided `node.yml` (written at the takeover) and `dmzd.yml`, but its questions 2 to 5 (paths, the fate of `gateway.yml`, who writes `node.yml`, the reference files) are open, so steps 3 and 4 of its build order are not started.

## Options

1. **WAN and LAN are named, never inferred.** `dmzctl takeover` takes `--wan NIC` and `--lan NIC` (name or MAC) and prompts for both at a terminal, listing each NIC with its MAC, address and whether it holds the default route; the default route is shown as a hint, not used as the answer. Interface addresses are set in the same dialogue (static, or `dhcp` for the WAN). The default route follows the role: the gateway belongs to the WAN, and when the box is reached through the NIC that becomes the LAN, the takeover says so and keeps the session alive through the hold (R-CLI-52 F1) until the operator confirms.
2. **The takeover writes `node.yml`** (the interfaces and this node's identity, Q-CFG-11) and the minimal `dmzd.yml`; `gateway.yml` is read for one more line and split by `dmzctl upgrade`. Every guide and the help text name `node.yml` and `dmzd.yml`.
3. **Every other source of network configuration is disabled, from one table** (Arch first, Q-FED-4 for the others): NetworkManager, netctl, dhcpcd, systemd-networkd files not written by dmzd, iwd/wpa_supplicant when unused, connman, wicd; each stopped, disabled and (on confirm) masked, restored by the rollback. `--keep UNIT` stays for one the operator wants.

## Needed from the owner

Option 1, 2 and 3 as written, or changes; and Q-CFG-11 questions 2 to 5, which gate the file rename (in particular: are the paths `/etc/dmz/node.yml` and `/etc/dmz/dmzd.yml`, and is the takeover the only writer of `node.yml`).

## Decision

Owner (2026-12-05), verbatim, on the three options: "1. lan and wan can be explicit.  2. yes.  3. yes."

- **1.** `--wan` and `--lan` are explicit (name or MAC) and prompted for at a terminal; the default route is a hint, not the answer.
- **2.** The takeover writes `node.yml` and a minimal `dmzd.yml`; guides and help name them. The file paths and the fate of `gateway.yml` are Q-CFG-11 questions 2 to 5, still open (the owner asked on 2026-12-05 for them to be explained).
- **3.** Every other source of network configuration is disabled from one table.

## Actions

- [x] Spec: R-CLI-70 (explicit `--wan` and `--lan`, no inference), R-CLI-52 and the suppression table (netctl, dhcpcd, iwd/wpa_supplicant), config.md (node.yml written at the takeover once Q-CFG-11 settles the paths). (371a57c0, 04621c23, 983c399c)
- [x] Build option 1 first; options 2 and 3 follow Q-CFG-11 and the table. (04621c23 (option 1), 983c399c (option 3), 2e100963 to 0382f186 (option 2 through Q-CFG-11))
