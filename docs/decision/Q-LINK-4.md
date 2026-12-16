---
id: Q-LINK-4
title: "A declared link's mtu: set it at the apply, or only at the next boot"
status: decided
raised: 2026-12-15
decided: 2026-12-16
decider: owner
blocks: [report-138]
spec: [docs/spec/network.md R-LINK-3, docs/spec/doctor.md AL-NET-1]
related: []
superseded_by:
kind:
---

# Q-LINK-4: A declared link's mtu: set it at the apply, or only at the next boot

Decision: C: a declared link's .network carries [Link] MTUBytes= (set at the apply), and doctor names the apply for a declared link.

## Question

R-LINK-3 renders a declared `ethernet` link's `mtu` as `MTUBytes=` in its `.link` file, which systemd applies only when udev processes the device
(boot, hotplug). An apply or a takeover leaves the live MTU as it was. On rig-deb-a (run 1736) the hypervisor hands the WAN NIC 9100, the config
declares 1500, and after a confirmed takeover the box runs at 9100 on a path that carries 1500, while `dmzctl doctor` (AL-NET-1) tells the admin to
"declare it under `links:` (mtu: 1500)", which is already done (report-138). rig-fed met the same in run 1104 and was rebooted past it.

## Options

- **A. The `.network` of a declared link also carries `[Link] MTUBytes=`.** networkd sets it at the apply's reconfigure and at every boot. Cost: the
  goldens with a declared `mtu` gain one line (gateway-bond-bridge and the others); on some hardware an MTU change resets the NIC (a link flap of a
  few seconds), once, when the live value differs.
- **B. Leave the MTU to udev; fix doctor's text.** For a declared link whose `.link` already says the configured value, AL-NET-1 says it takes effect
  at the next boot (or `udevadm trigger --action=add` of that NIC) and stays a defect. Cost: a takeover on a 9100 NIC runs with the wrong MTU until a
  reboot, which is the failure AL-NET-1 exists for (TLS handshakes hang).
- **C. Both:** A, and B's text for the case A cannot reach (a link networkd does not configure).

## Recommendation

C. The configured MTU should be the running MTU after the apply that confirms it; the flap happens once and only when the value is wrong. The doctor
text then fits the rare case left over.

## Decision

Owner (2026-12-16), verbatim: "q-link-4: option c"

The `.network` that configures a declared link with `mtu` (the WAN, a LAN zone, the HA link, or `10-dmz-link-<name>.network`) ends its `[Link]` with
`MTUBytes=<mtu>`, so networkd sets the MTU at the apply's reconfigure and at every boot; the `.link` (ethernet) and `.netdev` lines stay. A bond or
bridge member's `.network` has none (it takes the master's MTU). Doctor's AL-NET-1 for a link whose own `mtu` is declared names the apply instead
of asking for the declaration.

## Actions

- [x] R-LINK-3 text, render change and the goldens it changes (GOLDEN-CHANGES.md row), test `TestLink_RLINK3_MTUInNetwork` (2.1.98).
- [x] AL-NET-1 text for a declared link (TestCheckLinkMTUs_RDOC1_DeclaredLinkAboveIsNotAskedToDeclare); report-138 closed (2.1.98).
- [x] tests/rig/deb_stage.py and fed_stage.py stop counting the WAN's live MTU defect apart (2.1.98).
