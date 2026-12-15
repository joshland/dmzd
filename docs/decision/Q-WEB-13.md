---
id: Q-WEB-13
title: "NIC placeholders by device name on the workstation (zones and WANs), resolved on the node, and `dmzctl ifconfig`"
status: decided
raised: 2026-12-14
decided: 2026-12-14
decider: owner
blocks: []
spec: [docs/spec/webbs.md (R-WEB-56, R-WEB-70), docs/spec/cli.md (R-CLI-104), docs/spec/network.md (R-LINK-1, R-LINK-2)]
related: [Q-WEB-12]
superseded_by:
kind:
---

# Q-WEB-13: NIC placeholders by device name on the workstation (zones and WANs), resolved on the node, and `dmzctl ifconfig`

Decision: 1A and 2A: device names on the workstation resolved to MACs on the node; `dmzctl ifconfig` lists NICs and adopts or takes over specific ones.

## Question

Owner, 2026-12-14, verbatim: "webbs: when we're importing a config, we correctly identify the zone, we also need to specfiy the wans. I see the basic
setup and import - we need to be able to put in place holders for nics. I hate copying mac addresses. It's great how we use them, but they're
absolutely the devil. So when using webbs on a work station to create a demo config, and then render and copy it to the node, I want to have
pre-suggested device names which will allow auto-takeover. I think that we might concurrently needs dmzd ifconfig - a wrapper around
systemd/network which allows for simple device management. 1. webbs should permit me on my workstation to use expected device labels - ens18, or
whatever. Second, dmzctl ifconfig rename ens18 lan"

Two things to decide: what a device name typed on the workstation becomes on the node, and what `dmzctl ifconfig` is.

## Context

- On the workstation webbs binds nothing (R-WEB-70): zones and the WAN have no NIC, and `dmzctl config import FILE --zone lan=ens18` (R-CLI-104)
  binds them on the node, one prompt or `--zone` per slot, writing the NIC's MAC.
- The schema already has `match: {name}`, but it renders `OriginalName=`, which systemd matches against the kernel's own name (`eth0`), never a
  predictable name like `ens18` (report-137). A name can therefore not be kept as the binding; it can only be a placeholder that the node
  turns into the MAC.

## Options

**1. The workstation placeholder**

- **A (recommended): a device name per slot, resolved to the MAC on the node.** On the workstation the Zones page lists the WAN, every zone and the
  HA link, each with a "device on the node" field, pre-filled: from the node's real NICs when it is connected through the probe (R-WEB-58),
  otherwise `ens18`, `ens19`, ... in order (editable). The document carries it as `match: {name: ens18}`. On the node, `config import` and the
  takeover resolve every `match.name` to that NIC's permanent MAC and write `match: {mac}`, with no prompt when every name exists; a name
  that is missing, or one NIC named twice, refuses as today with the NIC list. Nothing renders `OriginalName=` for a resolved slot, which also
  closes report-137 for this path. Cost: the import, the takeover and the Zones page; one bed scenario.
- **B: keep the name as the binding** and render the `.link` with udev's `Property=ID_NET_NAME_*=ens18`. No MAC at all, but it relies on udev
  internals that differ between systemd versions and between path, slot and onboard names; unproven. Not recommended.

**2. `dmzctl ifconfig`**

- **A (recommended): a front end to the node's config, not a second network manager.** `dmzctl ifconfig` lists the NICs (name, MAC, link,
  driver, speed) with the slot that binds each; `dmzctl ifconfig rename ens18 lan` binds the slot `lan` (the WAN, a zone or the HA link, by
  its config name) to NIC `ens18`: it writes `match: {mac}` into node.yml with a restore point, and the next apply renames the NIC to the slot's
  interface name through dmzd's own `.link` file (R-LINK-1) as it does today. `--apply` applies at once, with the usual confirm.
- **B: a general wrapper around systemd-networkd** that writes its own `.link` and `.network` files outside the config. Two writers to
  `/etc/systemd/network` would fight dmzd's own rendering, the rollback and the takeover. Not recommended.

Also to confirm: under 2A, `rename ens18 lan` gives the NIC the slot's interface name (`lan0` when the zone's `name` is `lan0`), not a
literal `lan`; a literal name is `dmzctl ifconfig rename ens18 lan --name lan`, which also sets the zone's interface name.

## Recommendation

1A and 2A: names on the workstation, MACs on the node, with no MAC ever typed or copied, and one writer of the network files.

## Decision

Owner (2026-12-14), verbatim: "q-web-13: 1a and 2a;  dmzctl ifconfig should neatly display devices, and it should have suitable commands to adopt/takeover specific devices.  Other paths should probably remain unchanged."

What it means: on the workstation every slot (the WAN, each zone, the HA link) takes a device name, pre-filled and editable; the document carries
it as `match: {name}`, and on the node `config import` and the takeover resolve each name to that NIC's permanent MAC, without a prompt when every
name exists. `dmzctl ifconfig` shows the NICs in a neat table with the slot that binds each, and has commands that adopt a specific NIC into a slot
and take it over (through the existing apply and confirm). It writes the node's config only; dmzd stays the one writer of the network files. Other
paths stay as they are: binding by MAC, `--zone`, the prompts of `config import` for a slot without a name. The interface keeps the slot's own
name (`lan0`); the owner did not ask for a literal name, so no `--name` is built.

## Actions

- [x] The spec: R-WEB-70 (the device-name table on the workstation, the WAN and the HA interface included), R-CLI-104 (`config import` and
  `host takeover` resolve `match.name`), R-CLI-109 (a placeholder is replaced), R-CLI-116 (`dmzctl ifconfig`) (2.1.93).
- [x] The webbs Zones page, the import and takeover resolution (`internal/nicbind`), `dmzctl ifconfig`, with tests (2.1.93).
- [ ] A bed scenario from a workstation document (device names) to an automatic takeover on the KVM bed.
- [ ] report-137 for a device name written into node.yml by hand and applied without import or takeover (still `OriginalName=`).
