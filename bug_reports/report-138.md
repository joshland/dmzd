# report-138: a declared ethernet link's `mtu` takes effect only at the next udev pass, and until then doctor's AL-NET-1 tells the admin to declare what is declared

**Status:** fixed in 2.1.98 (Q-LINK-4 C: TestLink_RLINK3_MTUInNetwork, TestCheckLinkMTUs_RDOC1_DeclaredLinkAboveIsNotAskedToDeclare)
**Found:** 2026-12-15, rig-deb-a stage1 (run 1736); the same on rig-fed-1a (run 1104), where the stage tolerated it until a reboot
**Area:** links (`.link`), the apply, doctor
**Requirements:** R-LINK-3, AL-NET-1 (docs/spec/doctor.md)
**Severity:** medium: the box runs with an MTU its configuration refuses (rig: 9100 on a path that carries 1500) until the next boot, and the
doctor's remedy is wrong for the case

## What happens

R-LINK-3 renders a declared `ethernet` link's `mtu` as `MTUBytes=` in its `.link` file. systemd applies a `.link` file only when udev processes the
device (boot, hotplug, `udevadm trigger`), so `dmzctl apply` and `dmzctl host takeover` leave the live MTU as it was. On rig-deb-a the hypervisor
hands `ens18` MTU 9100; the stage declared it with `mtu: 1500`, took over and confirmed, and `dmzctl doctor` said:

    DEFECT  mtu.link ens18  [AL-NET-1] WAN ens18 has MTU 9100, above the configured 1500 ... Set the MTU on the link, or declare it under `links:` (mtu: 1500)

The link is declared under `links:` with `mtu: 1500`. The bed reproduces it: a link at MTU 9000, the declaration applied through the daemon,
`/sys/class/net/ens3/mtu` stays 9000, and `networkctl reconfigure` does not change it either (a `.link` setting).

## Expected

Either the apply sets a declared link's MTU now (the `.network` of the link carrying `[Link] MTUBytes=`, which networkd applies on reconfigure, or
the apply running `ip link set dev X mtu N` for a declared link whose live MTU differs), or doctor, for a declared link whose `.link` already says the
right MTU, says that the value takes effect at the next boot (or `udevadm trigger` of that NIC) instead of asking for the declaration.

Which one is a decision: a live MTU change drops the link's offloads and can drop a session on it for a moment, which is why it was left to udev.

## Reproduction

Local KVM bed, any confirmed box: `ip link set ens3 mtu 9000`; declare `links: [{name: ens3, kind: ethernet, match: {mac: ...}, mtu: 1500}]` in
dmzd.yml with `wan: {link: ens3}` in node.yml; `dmzctl apply`; `cat /sys/class/net/ens3/mtu` gives 9000; `dmzctl doctor` gives AL-NET-1.

## Where in the code

`internal/render/network.go` (R-LINK-3: `MTUBytes=` in the `.link` only); the doctor's MTU check (AL-NET-1 text).
