# report-139: the rollback restarts networking.service after ifup@IF, which leaves an allow-hotplug interface down: the node is unreachable

**Status:** fixed in 2.1.97 (TestRollbackScript_RCLI68_RestartsIfupdown, TestLiveRestore_RCLI64_StaticIPv4NextToSLAACIsRestored; rig proof: rig-deb-a run 1758, the reset after a confirm, then probe run 1759 with ifupdown in charge)
**Found:** 2026-12-16, rig-deb-a reset (run 1742); reproduced on the local bed
**Area:** takeover rollback (ifupdown hosts)
**Requirements:** R-CLI-68, R-CLI-64
**Severity:** critical on an ifupdown host whose management link is `allow-hotplug`: the way back cuts the node off, and its own dead-man runs the same
steps

## What happens

The takeover records the ifupdown units that ran before it (`/var/lib/dmz/takeover-before/ifupdown.units`) in the order systemd lists them:
`ifup@ens18.service`, then `networking.service`. The rollback restarted them in that order. networking.service's stop runs `ifdown` on every
interface that is up, the WAN included; its start raises only the `auto` interfaces, and Debian's installer writes `allow-hotplug` for the NIC it
installed over. The WAN stays DOWN. A later `ifup` of it fails with "Address already assigned" (the address stays on the down link), and the live
restore's `ip route replace default` is refused ("Nexthop has invalid gateway") because the link is down.

The unconfirmed rollback of the rig proof (run 1735) happened to pass; the stage's reset, which runs the same rollback script after a confirm, left
rig-deb-a without a network (run 1742; its runner has been offline since, and the dead-man, which runs the same script, did not bring it back). The bed
showed the same: ens3 DOWN, `ifup@ens3` failed.

## Fix

`restoreIfupdown` flushes the global addresses of ifupdown's interfaces and sets them up, restarts networking.service (first, whatever the record's
order), then restarts each `ifup@IF` and waits for its ifup to end (the unit is not a oneshot: the live restore would otherwise add the address first
and ifup fail with "Address already assigned"). The interfaces are the recorded `ifup@IF` units and those ifupdown's configuration raises
(`ifquery --list`, allow-hotplug and auto): a unit that had failed before the takeover is not in the record. The live restore sets each restored NIC up
and uses `ip addr replace`. The rig stage's dead-man no longer restarts `ifup@IF` a second time after the rollback script (that took the address and
route down again), and puts back a missing default route by itself.

Bed proof (2026-12-16, a guest set up like rig-deb-a, allow-hotplug static ens3): proof (takeover, rollback), stage1 (takeover, confirm), reset
(the rollback script after a confirm), stage1, reset: every check passes, `ifup@ens3` active after each way back.

## Recovery of rig-deb-a

At its console: `systemctl unmask networking.service ifup@.service; systemctl disable --now systemd-networkd.service systemd-networkd.socket;
ip addr flush dev ens18 scope global; ip link set ens18 up; systemctl restart ifup@ens18.service`.

## Where in the code

`internal/ctl/host/ifupdown.go` (`restoreIfupdown`), `internal/ctl/host/live.go` (`liveRestore`), `tests/rig/deb_stage.py` (`deadman_script`).
