---
id: Q-CLI-28
title: "dmzctl links: node.yml links (VLANs, trunks, bonds) built by dmzctl, and the box reachable on dmzd's own files before the takeover"
status: decided
raised: 2026-12-29
decided: 2026-12-29
decider: owner
blocks: []
spec: [cli.md, apply.md]
related: [Q-CFG-17, Q-CLI-22, Q-CLI-18]
issues: []
superseded_by:
kind:
---

# Q-CLI-28: dmzctl links, and a box on a VLAN trunk reachable on dmzd's own files before the takeover

Decision: A without a daemon mode: dmzctl creates and updates node.yml and overwrites the networkd files itself, dmzd and the firewall not running.

## Question

docs/install/SENSE-HA-TAKEOVER.md C1 has the admin write three systemd-networkd files by hand (trunk, VLAN netdev, VLAN network) so that a
box whose every network is a VLAN on one NIC can be reached before dmzd takes it over. The owner (2026-12-29): "I want to avoid that
requirement. Generally, if I have a node which requires vlans, it will already be difficult for the admin to handle. The node-specific
configuraiton, - node.yml could be built using the dmzctl. Maybe we need to have a dmzctl links command for setting up VLANs, Trunks, and
other exotic configurations. I am open to suggestions."

## Context

- `links:` is a node.yml key (Q-CFG-17, 2.5.31). Today it is written by the migrator (`--nic`, `--ha-vlan`, `--mgmt-vlan`) or by hand.
  `dmzctl iface` (Q-CLI-22) moves a role between NICs but knows nothing of VLANs, bonds or bridges.
- The C1 files are foreign to dmzd. Every report-180 fix exists because of them: R-APPLY-66 (drop a foreign VLAN that a planned one
  replaces, unless it carries the session), R-CLI-52 (rollback deletes the devices dmzd made), the Q-CLI-18 rename-back limited to physical
  NICs, R-CLI-70 (fast takeover refuses VLAN devices), and C8 (remove the files afterwards).
- What cannot go away: installing dmzd needs a network. The Arch live ISO has no VLAN setting, so on a trunk-only box the live session
  needs `ip link add ... type vlan` and an address (about four commands, gone at reboot) before `pacstrap`. That is the Arch install, not
  dmzd's configuration; dmzd can take over from the installed system on.

## Options

- **A. `dmzctl links` edits node.yml, and `dmzctl links up` makes the box reachable on dmzd's own files (recommended).**
  - `dmzctl links` (list), `links add vlan NAME --on PARENT --id N`, `links add bond NAME --nics A,B [--mode M]`,
    `links add bridge NAME --ports A,B`, `links remove NAME`. It is validated by the same code as dmzd, and NICs are named by kernel name,
    never by MAC.
  - `dmzctl links up NAME --address CIDR [--gateway IP] [--dns IP] [--ssh]` writes the files dmzd's renderer makes for that link chain
    and the address (the `10-dmz-*` names dmzd itself uses), and reloads networkd. It works in `arch-chroot` with `--no-reload`, so the box
    boots reachable.
  - C1 becomes: live ISO `ip link` lines, `pacstrap ... dmzd-all`, then in the chroot `dmzctl links add vlan lan0 --on ens16 --id 200`
    and `dmzctl links up lan0 --address <S1-LAN-ADDR> --gateway ... --ssh`. The migrator's node.yml (C2) has the same links. The takeover
    finds dmzd's own devices: nothing foreign to drop, nothing to rename, and C8 goes away. Cost: one new command, plus a node-only render
    path (links and one address, without dmzd.yml).
- **B. `dmzctl links` edits node.yml only.** The admin still writes C1's networkd files for the first boot. Cost: the hand step stays,
  which is what the owner wants gone.
- **C. A node-only mode of the daemon.** dmzd starts with node.yml and no dmzd.yml, and brings up the links and the addresses with only
  ssh admitted. Cost: a new daemon state, with its own rules for what it admits, beside the hold and provisioning modes. It is more than A
  needs.

## Recommendation

A. It removes the hand-written files and the foreign-device cases they cause, and it uses the renderer that already exists. The live-ISO
lines stay in the guide as part of installing Arch.

## Decision

Owner (2026-12-29), verbatim: "Critical path: configuring dmzd without requiring the admin to answer every question. I don't think that we
need to run dmzd on a half-config, but I also want the admin to learn about dmzd not systemd-networkd.  In all cases, we're going to ahve to
remove NetworkManager and other network control techniques.  Since we already can generate and control the systemd-networkd files, dmzctl
shuold be able to ceate/update node.yml and overwrite the systemd-networkd configs, even if dmzd and the firewall aren't running."

What it means:
- Option A, and not C: the daemon never runs on a partial configuration.
- `dmzctl links` creates and updates node.yml and writes the networkd files with dmzd's own renderer. dmzd and the firewall do not have to
  be running, and a node.yml with no `wan:` yet is allowed for this.
- Every `links` write stops and disables NetworkManager, netctl and the other network managers (the takeover's table, R-CLI-52), because
  dmzd's files and theirs cannot both control a link.
- Flags with defaults, not a dialog: the admin answers only what cannot be derived.
- The admin sees node.yml and dmzctl, never a networkd file.

Owner (2026-12-29), on which addresses go live before the takeover, verbatim: "While we're building the firewall, without dmzd we should not
enable traffic forwading.  If the admin starts interfaces or addresses, we should trust them."

- `links apply` brings up every link and every address that node.yml holds, the WAN included: the admin's configuration is trusted.
- It never enables forwarding. It writes only the network files (forwarding comes from dmzd's sysctl file, R-NET-7), and while dmzd is not
  running it turns IPv4 and IPv6 forwarding off and says so.

Owner (2026-12-29), on setting addresses before the takeover without editing files, verbatim: "yes, add the role command.  That works for me and
it will solve the problem.  Let's build it quickly." `dmzctl links role LINK wan|lan|interface --address ...` (R-CLI-124); `ha` stays with the
migrator and `ha add`.

Owner (2026-12-29), on bringing the links up before the takeover, verbatim: "As long as we can set the links, roles, and addreses, then we can
accept a reboot as the takeover step for these." A reboot is the documented way dmzd's networkd files take the links over from the
installer's or another manager's (`links apply --at-boot`, then reboot); nothing replaces a live device the admin's session may be on.

## Actions

- [x] Spec: R-CLI-120 (`dmzctl links` list, add, rm), R-CLI-121 (`links apply`: the render without dmzd, forwarding off), R-CLI-122 (the other network managers), R-CLI-70 amended (2.5.36).
- [x] Code (`internal/ctl/links`), tests, bed scenario V35 (2.5.36).
- [x] `links role` (R-CLI-124) and `links legacy` (R-CLI-123), 2.5.36.
- [ ] Debian: `links apply --at-boot` replacing ifupdown, on a Debian bed or box.
- [x] SENSE-HA-TAKEOVER part C rewritten for Arch and Debian (2.5.36); docs/snippets/links-vlan.yml names the command.
