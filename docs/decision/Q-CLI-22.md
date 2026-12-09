---
id: Q-CLI-22
title: "An interface verb (dmzctl iface) so an admin adds, lists and removes NICs by name, never by MAC"
status: decided
raised: 2026-12-08
decided: 2026-12-08
decider: owner
blocks: []
spec: [cli.md, config.md]
related: [Q-HA-32, Q-CLI-12, Q-CLI-13]
superseded_by:
kind:
---

# Q-CLI-22: An interface verb (dmzctl iface) so an admin adds, lists and removes NICs by name, never by MAC

Decision: `dmzctl iface list|add|rm` works on interface names; node.yml matches by MAC but no admin types one; `--mac` is optional; a changed MAC has an easy fix.

## Question

dmzd has no command to add, adopt, rename or release a NIC. A rename happens only as a side effect of `apply -e dmz_rename_links=true` or `host takeover --rename-links`
(`internal/apply/links.go`). Only `dmzctl ha add` finds NICs by the wire (R-CLI-78, layer 2). Without an interface verb the journeys initial setup, add an interface,
remove an interface and convert to HA (report-114, 2026-12-07) cannot be run as a short series of commands.

## Options

- A: `dmzctl iface` keyed on the interface name; node.yml keeps the MAC as the identity; the MAC is only an option.
- B: the admin types MAC addresses (as `ha convert` needs today). Rejected by the owner.

## Recommendation

A.

## Decision

Owner (2026-12-08), verbatim: "dmzctl iface list should resemble ip -br li, concise and clear.  The node.yml matches on mac address - as it should, but for ordinary operations, admins only want to deal with iface names either kernel or otherwise. I don't wnt the admin to ever need to type a mac address.  In the case that interface mac addresses are changed, we need an easy way to fix it.  --mac should be an option for admins who want to use the mac address instead of the ifname"

Also from the owner the same day, the journeys that matter: initial setup; add an interface (adopt and rename it); remove an interface (release it, drop the rename);
convert to HA and add a second node, including adoption over ssh. The layer-2 interface detection of `ha add` is the direction for all HA expansion.

What it means:

- `dmzctl iface list` prints one line per NIC in the manner of `ip -br link` (name, state, MAC, and the dmzd role or `free`).
- `iface add` and `iface rm` take a kernel name or the configured name, write the MAC into node.yml themselves and show the diff and plan first (the YAML stays the arbiter).
- `--mac` is accepted wherever a name is, for admins who prefer it. No documented flow requires typing a MAC.
- A NIC whose MAC changed (replaced card, VM clone) is found by doctor and mended by one command that shows the change to node.yml (name to be fixed in the spec).
- The layer-2 matcher of `ha add` becomes the shared code (`iface add --probe`).

## Actions

- [x] Spec (R-CLI-108 to R-CLI-111: list, assign, add, rm; the changed-MAC repair is `assign`; `iface add ha` and `--probe` not built; the diff-first rule is R-CLI-6's edit cycle); still open: the MAC-keyed identity in config.md.
- [ ] Tests named for the requirements; run on the local KVM bed before any rig.
- [ ] Extend `ha add` and `ha convert` to the vip shape on top of `iface` (a further record if the shape rules need an owner choice).
- [x] `ha add`: `--force` probes `node.yml`, `dmzd.yml` and the legacy `gateway.yml` on the second box, shows what is there, backs it up to /var/lib/dmz/backup before replacing it, and treats old secrets and pins separately (R-CLI-76 names only gateway.yml today).
- [x] `ha peer recover` (name for the spec): diagnose first (read only; presence and hashes, never content), then repair in a fixed order (secrets, then links via `iface fix`, then apply under the rollback window, then re-pair), ending with `converged`. Breaks the circle where an apply is refused for a missing HA secret or sync key (internal/apply/secrets.go) and the NIC fix needs that apply. Built as diagnosis and console steps only (R-HA-54, R-HA-55); no repair is carried out by the command.
- [x] Direction of trust in recovery: which node's secrets are the truth. Owner (2026-12-08): the admin alone decides which machine to trust, and a less capable admin under pressure may be confused, so the command gathers the evidence, recommends, and never picks silently. The rule is to be written in the spec (evidence list, the question put to the admin, refusal when the evidence conflicts). Written in R-HA-55: conflicting evidence prints the console steps and changes nothing.
- [x] Protection of a pair's secrets (name for the spec: `ha protect on|off|status`; "protected" is taken by R-SEC-39, so "sealed" or "secrets lock" may be better). Owner (2026-12-08): "Maybe we need a protected mode. In protected mode, a cluster will not have it's secrets overwritten without first removing the protected mode."; the flag is per node (owner: "flag is per-node, agreed"). A separate axis from maintenance (traffic, R-HA-6, tmpfs) and fault (derived): it is stored on disk, survives a reboot, and `status` shows both nodes' flags. While on, `bootstrap --join`, `--rotate-ha-secret`, `ha peer recover` repair, `ha add --force`, `secret set|generate` on the pair's files and `ha pair` re-pairing refuse and name the command that lifts it; apply, failover, maintenance and diagnosis stay allowed. Lifting is deliberate (host name typed, logged in pair.log). Switched on by `bootstrap` and `ha add` when the pair ends `converged`. Planned `ha rotate` (R-HA-26) lifts and restores it itself. Built as `ha seal` (R-HA-52, R-HA-53); the refusal in `ha peer recover` is not needed (it never overwrites).
- [ ] Answers of 2026-12-08 (owner, verbatim; the spec text follows them):
  - Split evidence in `ha peer recover`: "We should point at the consle steps for now.  Too much magic that we canno test will cause trouble. We want a clear plan and idempotence." No "trust the serving node" shortcut; with conflicting evidence the command prints the console steps and changes nothing.
  - `ha add --shape vip`: "I think that we should _require_ addresses. We can add an address finder function for making recommendations." The three WAN addresses are required input (YAML diff); a finder may recommend free ones, never choose.
  - Ending a pair (to standalone, keeping VIPs): "The node where we do the commands should keep the VIPs." Owner, later the same day: "As long as the other node has its ability to operate the VIPs removed/disabled this is good." So the other node is not left as it was: before the VIPs are kept here, it is made unable to operate them (held or its keepalived off, through the peer link); when it cannot be reached the command refuses until the admin confirms it is off or disconnected, because two nodes with one VIP is the failure to avoid. It stays unpaired until the command is run there.
  - The interface repair: "There is no way to fix interfaces without admin. fix might the wrong verb. This is ultimately about changing assignments that is the root behavior. Mistkens durring early provisioning could also be fixed this way." The repair is never automatic, and `iface fix` is replaced by a verb for changing an assignment (the spec names it; recommended `iface assign NAME NIC`, which also serves a changed MAC and a first-provisioning mistake; `add` and `rm` stay for create and release).
  - Seal default: "If we have a sealed mode automatically, it would automatically follow the master." Then, decided: "Yes, that is the hard one. IF the seal is automatic, it _must_ follow the master.  But, I think that sealing does not need to be automatic.  During ha setup or pairing, it would make sense to auto-seal the primary node. \"prevent accidents\"." So: the seal is per node and manual (`ha seal on|off`), except that `ha setup`, `bootstrap` and `ha add` seal the primary node when pairing completes. It is never moved by a failover. "Primary" is read as the configured role in node.yml, not the VRRP master (to be confirmed by the owner); the secondary is not sealed automatically, since it is the node that may be rebuilt.
- [x] Fix report-114 first (separate commit; not blocked by this record). Done in 20d8a9d1 (2.1.59).
- [x] `dmzctl iface rename` built (R-CLI-113, 2.1.63): the rename as its own command, runtime, no apply, no secrets.
- [ ] Interface names (owner, 2026-12-08): "This is not a workstation or server firewall, it's a dedicated firewall. We don't want to keep the names." dmzd names every NIC it holds (`wan0`, `lan0`, `ha0`, zone names); there is no keep-the-kernel-name journey and no `--keep-name`. R-CFG-8 and R-LINK-1 still accept any valid name; the spec text to follow says the names are dmzd's. Open: `iface assign` and `iface add` write the MAC and the name but do not rename the NIC (the rename runs only with `apply -e dmz_rename_links=true` or `host takeover --rename-links`), so "adopt and rename" is two commands; decide whether the iface verbs offer the rename themselves (from the console only, under the rollback window).
