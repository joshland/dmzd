# Reading the box's metrics: what a moving counter means

Tools: `dmz_rates` (now), `dmz_metrics` (detail), `dmz_prom_range` (history), all read only. Sets: `dmzd` (dmz_*), `node` and `node_slow` (node_*,
the host, passed through dmzd; R-API-15). Rates are per second; a counter going down is a reset (a restart, a link that went away).

| Counter that moves | What it means | Look next | Usual fix (the user decides) |
|---|---|---|---|
| `dmz_link_rx_dropped_total` / `node_network_receive_drop_total` on one NIC | the kernel dropped received packets: ring full, no buffer, or traffic for a protocol nobody handles (IPv6 on a v4-only link, LLDP, broadcasts) | `node_softnet_dropped_total`, `node_ethtool_*miss*`/`*fifo*` (set node_slow); is it steady at a low rate (often harmless frames) or does it rise with traffic? | ring size or IRQ spreading for the NIC; harmless frames: nothing to fix |
| `dmz_link_rx_errors_total`, `node_ethtool_*crc*`, `*_align_*` | frames damaged on the wire | the cable, the switch port's counters, duplex/speed | replace the cable, fix the port |
| `node_softnet_dropped_total`, `node_softnet_times_squeezed_total` per CPU | the CPU that takes the NIC's interrupts cannot keep up (packets dropped before the firewall sees them) | `node_softirqs_total{vector="NET_RX"}` per CPU, the top interrupt sources, CPU busy in softirq | spread the queues over CPUs (RSS/RPS), `performance.flowtable`, a faster box |
| `node_netstat_TcpExt_ListenDrops`, `Udp_RcvbufErrors` | a local service (dnsdist, Kea, the API) could not accept or read fast enough | `dmz_unit_cpu_*` and `dmz_unit_pressure_*` of that service | the service's own limits; a DNS or DHCP storm upstream |
| `dmz_conntrack_entries / dmz_conntrack_max` near 1 | the connection table is full: new connections are dropped | traffic per LAN, a scanner or a client with many flows | `performance.conntrack_max`; find the client |
| `dmz_nft_counter_*` named drop counters | the firewall dropped by rule | which counter (its name says the rule) | a missing port forward or `lan_to_local` service, or a real block |
| `dmz_unit_restarts_total` | systemd restarted a service | `journalctl -u <unit>` (the user runs it), `dmz_unit_oom_kills_total` | the service's error in the journal |
| `dmz_unit_oom_kills_total` | the kernel killed a service's process for lack of memory | `dmz_unit_memory_peak_bytes`, host memory, swap | more memory, a smaller cache (Knot, dnsdist) |
| `dmz_unit_pressure_waiting_seconds_total{resource=...}` above a few % | that service waits for CPU, memory or IO | the host's `node_pressure_*` | the box is short of that resource |
| `dmz_bgp_import_filtered_total`, `changes(dmz_bgp_session_up[15m])` | routes refused by the filter; a flapping session | `dmzctl routing status` | the neighbour's announcements, the link |
| `dmz_ha_guard_path_drops`, `dmz_ha_path_penalty` | heartbeat frames lost on an HA path; a damped path | the HA link's NIC errors | the HA cable or switch |
| `dmz_dir_bytes` growing | a directory fills the disk | which path | `paccache -rk2`, `journalctl --vacuum-size=`, old restore points |

**A steady 0.5 per second of `rx_dropped` on one NIC is spanning tree** (field, 2026-11-26): the upstream switch sends an STP BPDU to
`01:80:c2:00:00:00` every 2 s (its hello time), the NIC is not a bridge, so the kernel discards each one and counts it. Confirm with
`sudo tcpdump -eni wan0 -c 10 'not ip and not arp and not ip6'` (the lines say `STP`, 2 s apart) and `ip -s -s link show wan0` (`missed` 0). Harmless;
it stops only if the switch port is an edge port with BPDU filtering. LLDP (`ethertype 0x88cc`, every 30 s) adds about 0.03 per second the same way.

A rate that is constant and small (a few per second, all day) on a WAN is usually frames the box does not route (IPv6 router advertisements on a
v4 WAN, the ISP's broadcasts) and harmless; one that rises with traffic or starts at a moment is a real limit. Compare with `dmz_prom_range` over
the day before saying which.
