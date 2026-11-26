---
id: Q-HA-32
title: "Adding a second node from the primary's CLI: reach a pristine Arch box, read its interfaces, check the network, without a security hole"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/cli.md (R-CLI-66 ha convert), docs/spec/ha.md, docs/contracts/]
related: [Q-CLI-19, Q-WEB-1, Q-HA-11, Q-HA-12]
superseded_by:
---

# Q-HA-32: Adding a second node from the primary's CLI

## Question

A single box is in service and the admin wants a pair. Owner (2026-11-25), verbatim: "If we build a single node and decide to add a second node, from the cli, we can probably assume that the admin has access to the backup node in arch-pristine state.  We should be able to connect for key details (interfaces), and there should likely be some simple network validation possible.  If this requires additional spec cyces, I am fine with it  I want to make secondary host setup as simple as possible without creatign security holes."

How does the primary reach the second box, what does it read and check there, and how is the second node brought up, so that the whole thing is one guided command (`dmzctl ha add`, the `ha` verb of Q-CLI-19) and opens nothing that stays open?

## Context

What exists today:
- `dmzctl ha convert` (R-CLI-66, [HA-CONVERT.md](../install/HA-CONVERT.md)) writes both nodes' documents from the single box's, but needs the second node's MACs and addresses typed in, and the admin copies and applies the secondary's document by hand: 15 to 17 commands ([CLI-REVIEW.md](../dev/CLI-REVIEW.md) scenario c).
- `bootstrap join` (internal/ctl/bootstrap/join.go) already hands the pair's secrets (VRRP password, sync key, tunnel keys) from the primary to the secondary inside an SSH session, never on a screen or in a log.
- webbs pairing ([webbs-pairing](../contracts/webbs-pairing.md), R-WEB-19, R-WEB-20) finds a peer over IPv6 link-local and pairs with a one-time code, three wrong codes lock, twelve switch pairing off.
- The secondary's bring-up is the takeover with its rollback window (R-CLI-52, R-CLI-70 to 74).

"Pristine Arch" means: installed, reachable over ssh by the admin (a key or a password, with sudo), no dmzd yet, its NICs under their kernel names, possibly systemd-resolved and DHCP on one NIC.

## Options

- **A. Over SSH, driven from the primary** (recommended). `dmzctl ha add admin@<address>`:
  1. **Connect** with the admin's own ssh (agent or password prompt), the host key fingerprint shown and confirmed on first use; nothing is stored on either box except what step 6 installs.
  2. **Read** (read-only commands): hostname, kernel and pacman versions, NICs (name, MAC, driver, carrier, speed, MTU), addresses and routes, time sync, free disk.
  3. **Match the NICs by the wire**, not by name: the primary sends a probe (an IPv6 link-local echo to all-nodes, or an L2 frame with a nonce) out of its LAN, HA-link and WAN NICs and the secondary reports which of its NICs saw each one. Result: "secondary ens19 is on the primary's LAN, ens20 on the HA link, ens18 on the WAN side".
  4. **Validate the network**, each a pass, warn or fail line: HA link cabled with carrier on both ends and the probe through; same MTU end to end on each shared segment; the secondary's WAN NIC in the WAN subnet with the gateway answering (or a free address offered); the VIP addresses and the secondary's planned addresses free (duplicate address detection, arping); clocks within a few seconds; the same dmzd version available; no second DHCP server on the LAN; the secondary can reach the package source.
  5. **Write** both documents (as `ha convert` does today, with the matched MACs filled in), show the difference for the primary and the full secondary document, and ask.
  6. **Bring up the secondary**: install the package, hand over the secrets inside the session (the `bootstrap join` bundle), run its takeover with the rollback window, then apply the primary's pair document with its own window; each side confirms itself only when the pair checks pass (peer reachable on the HA link, one master).
  Security: no new listener on either box, no stored password, no key left on the secondary unless the admin chooses one for later `--host` use, secrets only inside the ssh session, every command run on the secondary is printed (and journaled, R-LOG-12), and sudo on the secondary is the admin's own.
- **B. Pairing over IPv6 link-local with a one-time code** (the webbs contract with a CLI face). The admin runs `dmzctl ha join` on the second box's console (after installing the package there); it shows a code; `dmzctl ha add` on the primary finds it on the HA link and pairs with the code. No ssh needed and no address to know, but the package must be installed by hand first, and a listener runs on the secondary while pairing.
- **C. A + B**: ssh when the admin has it, the code when the second box is only reachable on its console. Most convenient, two paths to prove.
- **D. Keep today's `ha convert`**, with the NIC questions and a network checklist in the runbook only.

## Recommendation

A. The owner's premise is ssh access to a pristine box, which A uses as it is; it needs no new listener and reuses the secret handover that exists. The wire match (step 3) removes the most error-prone input of today's `ha convert` (which MAC is which). B can follow if a field case needs a box without ssh.

Spec work this needs (the owner accepts extra spec cycles): an interface contract in `docs/contracts/` for the primary-to-secondary session (messages, the probe, what is read, failure behaviour, what is left behind), the requirements for `ha add` in cli.md, the validation checks as named checks (each with a test against a fake remote and a rig block on rig 1b, which is exactly this shape: a single box plus a pristine one).

## Decision

Owner (2026-11-25), verbatim, on the options: "webbs is best for initial seup and provisioning (it literally means web-bs or web bullshit).  Adding a second node should not require a masters degree in networking, only competence.  I hate how pfsense and opnsense handle HA node additions."

What the *Sense way asks of the admin, which this must not: assign the same interface names on both boxes by hand, configure CARP on every interface with matching VHIDs and passwords, pick and address a pfsync interface, set up XMLRPC sync with a user and password and choose what to sync, then repeat for every change on the backup. Both A and B avoid all of it (NICs matched by the wire, the VIPs, secrets and sync from the primary's document); the open point is which face the admin uses on the second box.

Asked which face (the CLI on the primary over ssh, webbs on the second box, or both), the owner chose "Primary's CLI over ssh (Recommended)": option A. `dmzctl ha add admin@<address>` on the primary; the admin never logs in to the second box; webbs stays the tool for a box's initial setup and provisioning.

## Actions

- [x] Contract ([ha-add.md](../contracts/ha-add.md)) and spec (R-CLI-76 to R-CLI-80); `dmzctl ha add` with a fake-remote test per step; HA-CONVERT.md points to it and stays the manual path (2.0.6). Version 1: the shared-WAN shape with a dedicated HA NIC; the pairing codes are compared by `ha add` over the confirmed ssh session.
- [x] The local bed: V15 (end to end, 13 of 13) and V16 (the revert, 9 of 9), 2026-11-26.
- [ ] A rig 1b block from a pristine snapshot (the package install); the dead-man after a killed run; then the field (x762).
