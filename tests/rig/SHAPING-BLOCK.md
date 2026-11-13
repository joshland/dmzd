# Rig block SHP: WAN shaping (CAKE), F-1, Q-NET-5

Status: written, not run. No suite code exists yet; this is the description a suite file (`suite_shp.py`, in the style of `suite_n.py`) implements. Evidence names:
R-NET-12, R-HA-40, R-APPLY-60, R-CLI-50.

The rig kernels need `sch_cake`, `ifb` and `act_mirred` (Arch's kernel has them as modules; the block's first step loads them and fails with a clear message if not).

## SHP1: single node (rig-2: hostc, cli2), no HA

1. Take hostc's config (`examples/rig/gateway-hostc.yml`) and add `wan.shaping: {down: 100mbit, up: 20mbit}`. `dmzctl validate`, plan, apply.
2. Assert: `/usr/lib/dmz/shaping.sh` and `dmz-shaping.service` exist and the service is active; `tc qdisc show dev wan0` has `qdisc cake ... bandwidth 20Mbit`;
   `ip -d link show ifb-wan0` is an `ifb` device and up; `tc qdisc show dev ifb-wan0` has `cake ... bandwidth 100Mbit ... ingress`; `tc filter show dev wan0 parent ffff:`
   has a `mirred` action to `ifb-wan0`. `dmzctl shaping status` exits 0 and prints the same rates.
3. Throughput: `iperf3` from cli2 through hostc to the server on the WAN side (cliw) in both directions: the measured rates are within 15 % below the configured
   ones (upload at most 20 Mbit/s x 1.05, download at most 100 Mbit/s x 1.05) and above 50 % of them.
4. Latency under load: a ping from cli2 to cliw during a saturating download stays under the idle ping + 50 ms with shaping on (the same run with shaping removed in
   step 6 is the comparison and is only reported, not asserted).
5. Reboot hostc: after boot the qdiscs, the IFB device and the redirect are back (the boot unit).
6. Remove `wan.shaping` from the config, apply: `dmz-shaping.service` and `/usr/lib/dmz/shaping.sh` are gone, `tc qdisc show dev wan0` has no `cake`, `ifb-wan0`
   does not exist, `dmzctl shaping status` says `wan.shaping is not set` and exits 0 (R-APPLY-60).
7. The counters: with shaping back on, wait 3 minutes under load; `/var/lib/dmz/shaping-seen.json` exists and `dmzctl shaping status` prints `seen up to` with a down value
   above 50 mbit (R-CLI-50).

## SHP2: the vip-ha pair (rig-1: hosta, hostb, cli1): only the active node shapes

1. Add `wan.shaping: {down: 100mbit, up: 20mbit}` to both nodes' configs (the same keys; the pair's drift check treats it as shared config), apply on both.
2. Assert: on the VRRP MASTER the qdiscs, the IFB device and the redirect are present and `dmzctl shaping status` exits 0; on the BACKUP none of them is present, `dmz-shaping.service` does
   not exist, `dmzctl shaping status` exits 0 and says `as expected: this node is not active`.
3. Failover (soft, `dmzctl ha maintenance` on the master, and hard, `ip link set` down on the master's LAN or WAN): within 10 s of the role change the new master has the qdiscs,
   the old master (once reachable) has none, and `journalctl -t dmz-ha` on the new master has a `VRRP state: MASTER` line followed by no `WAN shaping: role change failed`.
   The iperf3 download through the pair after the failover is again at the configured rate.
4. Flap: three role changes inside the R-HA-30 window; after each, exactly one node shapes. No node shapes twice or neither (checked on both after the last change settles).
5. Apply on the master with a changed rate (`up: 25mbit`): the master's egress qdisc shows 25Mbit; the backup is unchanged (no qdisc).

## SHP3: the shared-WAN pair (rig-sa: sa-a, sa-b, sa-cli, sa-isp)

1. As SHP2 with the shaper on the underlay: `tc qdisc show dev wan0p` (the `underlay_name` default) and `ifb-wan0p`, not on the macvlan `wan0`.
2. Failover through the guard (R-SW-*, takeback): the new active node shapes after the pivot (`wan.sh` runs first in `notify.sh`); sa-cli's download stays at the configured rate.
3. Stop keepalived (STOP): the node removes its qdiscs (`role STOP`).

## Cleanup

Remove `wan.shaping`, apply on every node of the block, assert `tc qdisc show` has no `cake` anywhere and no `ifb-*` device exists.
