# report-57: a shared-WAN pair waits 120 s for network-online on every boot (no link is required for online)

- **Status:** fixed in 1.40.98 (Q-NET-6 decided: option D with B, R-SW-45); rig proof open (Z on rig-sa)
- **Found:** 2026-11-25, rig run 802 (rig-sa, 1.40.96, phase Z): `Z.B1.ready-after-guard` FAIL 121.6 s (limit 73 s), `Z.B2.master-after-guard` FAIL
  123.9 s (limit 16.6 s). Z on rig-1 (vip-ha, run 805) passed.
- **Area:** network rendering, boot ordering
- **Requirements:** R-SW-6, R-SW-7 (the limits); no requirement covers network-online (PLAN.md:113)
- **Severity:** medium for a shared-WAN pair: after every boot DHCP, VRRP and the resolvers start two minutes late

## What happens

Loki, rig-sa-b: `Starting Wait for Network to be Online` at boot, `Timeout occurred while waiting for network connectivity` 120 s later, Kea starting
in the same second (the milestones: guard 20.1 s, overlay 21.9 s, kea 140.1 s, keepalived 140.6 s). Every link was up within two seconds
(ens18, ens19, ens20, wgha0 configured; `wan0` unmanaged). dmzd renders `RequiredForOnline=no` on every link of a shared-WAN pair (the underlay
`10-dmz-wan.network`, the LAN, the HA link, the overlay) and the shared `wan0` is unmanaged; `systemd-networkd-wait-online` succeeds only when at
least one link counts as online (systemd 262 man page), so it can only time out. A VIP pair or a single box renders the WAN as
`RequiredForOnline=routable` and is not affected. report-38 had the same symptom from a rig NIC (ens21); this one is dmzd's rendering.

## Expected

The pair's services start as soon as its links are up (R-SW-6: the guard ready within the listen time and the sync bound; R-SW-7).

## Fix

Q-NET-6 (owner, 2026-11-25: option D; B as recommended): the HA link of a shared-WAN pair is `RequiredForOnline=degraded` and a drop-in caps
`systemd-networkd-wait-online` at 10 s (R-SW-45, `internal/render/network.go` networkHaLink and networkWaitOnline). Test:
TestOnline_RSW45_EveryPlanHasALinkThatCountsForOnline (every reference example has a link that counts; fails on the old output). Proof: Z on rig-sa.

## Related decisions

Q-NET-6; report-38.
