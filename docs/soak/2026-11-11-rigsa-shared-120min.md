# Soak report

## Comparison

| run / node | minutes | RSS dmzd last kB | dmzd growth % | dmzd CPU % | mem avail min MB | swap peak MB | conntrack peak | HA changes |
|---|---|---|---|---|---|---|---|---|
| run-209 / hosta | 119.8 | - | - | - | 7184 | 0 | 22632 | 12 |
| run-209 / hostb | 119.8 | - | - | - | 7189 | 0 | 21688 | 13 |

## run-209 / hosta

Duration 119.8 min, 240 rows. Load average (1 min) peak 0.86.

| daemon | RSS first kB | RSS last kB | RSS peak kB | growth % | fd first/last/max | CPU s | CPU % avg | threads peak |
|---|---|---|---|---|---|---|---|---|
| dmz-ha-guard | 15576 | 18552 | 18552 | +19.1 | 8/8/11 | 19.6 | 0.27 | 11 |
| dnsdist | 58576 | 58716 | 58716 | +0.2 | 86/86/86 | 4.2 | 0.06 | 23 |
| kea-dhcp4 | 21248 | 21688 | 21688 | +2.1 | 35/35/35 | 3.3 | 0.05 | 13 |
| kresd | 21840 | 19592 | 21840 | -10.3 | 22/22/22 | 0.7 | 0.01 | 1 |
| keepalived | 10264 | 10264 | 10264 | +0.0 | 32/32/32 | 2.8 | 0.04 | 2 |
| conntrackd | 5256 | 18020 | 18020 | +242.8 | 17/17/17 | 284.4 | 3.96 | 1 |

- Memory available minimum: 7184 MB; swap peak 0 MB
- Conntrack peak 22632 of max 262144 (headroom 91.4 %)
- nft ruleset size (bytes): first 5340, last 5188, max 5340
- HA state changes: 03:52:00Z (+10.0 min) MASTER to FAULT; 03:53:00Z (+11.0 min) FAULT to BACKUP; 04:07:33Z (+25.6 min) BACKUP to MASTER; 04:22:06Z (+40.1 min) MASTER to FAULT; 04:23:06Z (+41.1 min) FAULT to BACKUP; 04:37:07Z (+55.1 min) BACKUP to MASTER; 04:52:11Z (+70.2 min) MASTER to FAULT; 04:53:11Z (+71.2 min) FAULT to BACKUP; 05:07:12Z (+85.2 min) BACKUP to MASTER; 05:22:16Z (+100.3 min) MASTER to FAULT; 05:23:16Z (+101.3 min) FAULT to BACKUP; 05:37:18Z (+115.3 min) BACKUP to MASTER
- Failover events: #0 soft at 03:52:00Z; #2 soft at 04:22:00Z; #4 soft at 04:52:00Z; #6 soft at 05:22:00Z

RSS over time (per daemon, scaled to its own range) and conntrack:

```
dmz-ha-guard   ▁▁▁▁▁▁▁▁▁▁▁▁▁███████████████████████████████████
dnsdist        ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█████████████████████████
kea-dhcp4      ▁▂▂▂▂▂▂▂▂▂▃▃▃▃▃▃▃▃▃▃▃▃▃█████████████████████████
kresd          █▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁
keepalived     ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁
conntrackd     ▁▃▄▄▄▄▄▄▄▄▅▅▅▅▅▅▅▅▅▅▅▅▆▆▆▆▆▆▆▆▆▆▆▆▇▇▇▇▇▇▇▇▇▇▇▇██
conntrack      ▆███▁▁▁▁▁▁██████▁▁▁▁▁▁██████▁▁▁▁▁▁██▇███▁▁▁▁▁▁██
```

| test | result | detail |
|---|---|---|
| S.dut.preflight | PASS | CI server reachable (http 200) |
| S.dut.deadman | PASS | dead-man timer armed for 40 min |
| S.apply.health | PASS | role rc=0 in 13s, changed=36, CI reachable=True (200) |
| S.apply.guard-config | PASS | the guard runs mode='manual' window=None delay=300 (applied: {'mode': 'manual'}); matched after 0 s |
| S.SW1.C2 | PASS | second apply changed=0 |
| S.SW1.active | PASS | hosta holds wan0 with 100.64.77.10 after 2s: {'exists': True, 'mac': '02:dd:7a:00:11:99', 'ips': ['100.64.77.10']} |
| S.SW1.mac | PASS | wan0 has the shared MAC 02:dd:7a:00:11:99 (want 02:dd:7a:00:11:99, ens18 keeps bc:24:11:d2:fc:04) |
| S.SW1.route | PASS | route to the internet: 203.0.113.10 via 100.64.77.1 dev wan0 src 100.64.77.10 uid 0 |
| S.SW1.lease-server | PASS | the lease came from 100.64.77.1 (LEASE_SERVER in wan-lease.env): '100.64.77.1' |
| S.SW1.dhcpcd | PASS | dhcpcd runs for wan0 only: '50496 dhcpcd: wan0 [ip4]\n50497 dhcpcd: [privileged proxy] wan0 [ip4]\n50498 dhcpcd: [control proxy] wan0 [ip4]\n50555 dhcpcd: [BOOT |
| S.SW1.state | PASS | keepalived state MASTER (want MASTER); status: '": null, "wan_holder": false, "lease": {"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": 17943307 |
| S.SW1.arp-sysctls | PASS | hosta: (arp_ignore, arp_announce) {'ens18': (1, 2), 'wan0': (1, 2)} (want (1, 2) on the underlay and on wan0 where it exists: no ARP flux between the two NICs) |
| S.SW1.status-text | PASS | dmzctl ha status shows the shared-WAN block: '; mode manual\n  last pivot to active at 2026-11-10 19:41:21, 860 ms from the notify to the first DHCP ACK; lease  |
| S.SW1.guard | PASS | dmz-ha-guard and keepalived active on hosta |
| S.SW1.underlay | PASS | ens18 has the rig address 10.77.9.160 and IPv6 off (disable_ipv6=1) |
| S.SW1.ci | PASS | the node still reaches CI |
| S.S.pre.settled | PASS | hosta: holds wan0, state MASTER, ready=True after 29s |
| S.S.event0.soft.services | PASS | hosta after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event1.hard.services | PASS | hosta after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event2.soft.services | PASS | hosta after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event3.hard.services | PASS | hosta after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event4.soft.services | PASS | hosta after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event5.hard.services | PASS | hosta after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event6.soft.services | PASS | hosta after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event7.hard.services | PASS | hosta after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.rss-fd | PASS | hosta: no daemon grew past 5 % and no fd leak; rss {"dmz-ha-guard": {"first_kb": 18532, "last_kb": 18552, "growth_pct": 0.11}, "dnsdist": {"first_kb": 58712, "l |
| S.S.ha-flaps | PASS | hosta: HA state changed 12 times in 119.8 min (failovers on: expected) |
| S.S.memory | PASS | hosta: lowest MemAvailable 7184 MB, swap peak 0 MB, conntrack peak 22632 |

## run-209 / hostb

Duration 119.8 min, 240 rows. Load average (1 min) peak 0.41.

| daemon | RSS first kB | RSS last kB | RSS peak kB | growth % | fd first/last/max | CPU s | CPU % avg | threads peak |
|---|---|---|---|---|---|---|---|---|
| dmz-ha-guard | 15432 | 16288 | 16456 | +5.5 | 9/8/10 | 19.1 | 0.27 | 12 |
| dnsdist | 58916 | 59120 | 59120 | +0.3 | 86/86/86 | 4.3 | 0.06 | 23 |
| kea-dhcp4 | 21156 | 21632 | 21632 | +2.2 | 33/33/33 | 3.4 | 0.05 | 13 |
| kresd | 16948 | 17572 | 17580 | +3.7 | 22/22/22 | 0.7 | 0.01 | 1 |
| keepalived | 10288 | 10644 | 10644 | +3.5 | 32/32/32 | 2.7 | 0.04 | 2 |
| conntrackd | 5272 | 26364 | 26364 | +400.1 | 17/17/17 | 266.7 | 3.71 | 1 |

- Memory available minimum: 7189 MB; swap peak 0 MB
- Conntrack peak 21688 of max 262144 (headroom 91.7 %)
- nft ruleset size (bytes): first 5177, last 5191, max 5428
- HA state changes: 03:52:00Z (+10.0 min) BACKUP to MASTER; 04:07:02Z (+25.0 min) MASTER to STOP; 04:08:04Z (+26.1 min) STOP to BACKUP; 04:22:06Z (+40.1 min) BACKUP to MASTER; 04:37:07Z (+55.1 min) MASTER to STOP; 04:38:09Z (+56.2 min) STOP to BACKUP; 04:52:11Z (+70.2 min) BACKUP to MASTER; 05:07:12Z (+85.2 min) MASTER to STOP; 05:08:14Z (+86.3 min) STOP to BACKUP; 05:22:16Z (+100.3 min) BACKUP to MASTER; 05:37:18Z (+115.3 min) MASTER to STOP; 05:37:49Z (+115.8 min) STOP to FAULT; 05:38:19Z (+116.3 min) FAULT to BACKUP
- Failover events: #1 hard at 04:07:00Z; #3 hard at 04:37:00Z; #5 hard at 05:07:00Z; #7 hard at 05:37:00Z

RSS over time (per daemon, scaled to its own range) and conntrack:

```
dmz-ha-guard   ██████████▁███████████▆███████████▁███████████▆█
dnsdist        ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█████████████████████████
kea-dhcp4      ▁▁▁▁▁▁▁▁▁▁▄▄▄▄▄▄▄▄▄▄▄▄▄█████████████████████████
kresd          ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█████████████████████████
keepalived     ▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▁▁▁▁▁▁▁▁▁▁▁▁▇▇▇▇▇▇▇▇▇▇▇▇██
conntrackd     ▁▁▁▁▁▂▂▂▂▂▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇██████████████
conntrack      ▁▁▁▁▇█████▁▁▁▁▁▁██████▁▁▁▁▁▁▇█████▁▁▁▁▁▁██████▁▁
```

| test | result | detail |
|---|---|---|
| S.SW0.mac-hostb | PASS | hostb with MAC 02:77:5a:0b:00:01 on ens18: arping 10.77.9.166 (the peer's macvlan): replies from ['02:77:5a:0c:00:01', 'bc:24:11:0b:fe:76'] (want 02:77:5a:0c:00 |
| S.dut.preflight | PASS | CI server reachable (http 200) |
| S.dut.deadman | PASS | dead-man timer armed for 40 min |
| S.apply.health | PASS | role rc=0 in 11s, changed=36, CI reachable=True (200) |
| S.apply.guard-config | PASS | the guard runs mode='manual' window=None delay=300 (applied: {'mode': 'manual'}); matched after 0 s |
| S.SW1.C2 | PASS | second apply changed=0 |
| S.SW1.standby-state | PASS | hostb is BACKUP after 3s (want BACKUP); ready=True; 'g": null, "wan_holder": true, "lease": {"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": 179 |
| S.SW1.standby-no-wan | PASS | hostb has no wan0 and no dhcpcd (wan={'exists': False, 'ips': [], 'mac': None}, dhcpcd=[]) |
| S.SW1.arp-sysctls | PASS | hostb: (arp_ignore, arp_announce) {'ens18': (1, 2)} (want (1, 2) on the underlay and on wan0 where it exists: no ARP flux between the two NICs) |
| S.SW1.status-text | PASS | dmzctl ha status shows the shared-WAN block: ' 100.64.77.1, expires 2026-11-10 09:12:52 (EXPIRED)\n  takebacks  0 of 3 automatic in the last 3600 s; mode manual |
| S.SW1.guard | PASS | dmz-ha-guard and keepalived active on hostb |
| S.SW1.underlay | PASS | ens18 has the rig address 10.77.9.161 and IPv6 off (disable_ipv6=1) |
| S.SW1.ci | PASS | the node still reaches CI |
| S.S.pre.settled | PASS | hostb: does not hold wan0, state BACKUP, ready=True after 0s |
| S.S.event0.soft.services | PASS | hostb after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event1.hard.services | PASS | hostb after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event2.soft.services | PASS | hostb after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event3.hard.services | PASS | hostb after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event4.soft.services | PASS | hostb after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event5.hard.services | PASS | hostb after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event6.soft.services | PASS | hostb after the soft failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.event7.hard.services | PASS | hostb after the hard failover: {'keepalived': True, 'dmz-ha-guard': True} |
| S.S.rss-fd | PASS | hostb: no daemon grew past 5 % and no fd leak; rss {"dmz-ha-guard": {"first_kb": 16212, "last_kb": 16288, "growth_pct": 0.47}, "dnsdist": {"first_kb": 59116, "l |
| S.S.ha-flaps | PASS | hostb: HA state changed 13 times in 119.8 min (failovers on: expected) |
| S.S.memory | PASS | hostb: lowest MemAvailable 7189 MB, swap peak 0 MB, conntrack peak 21688 |
