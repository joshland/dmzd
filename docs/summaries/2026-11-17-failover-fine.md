# Shared-ha failover, measured with the 20 ms probe (run 579, 1.40.26)

Source: rig SA phase W, `W.*.outage-fine` (cli1 to the fake ISP's test services, UDP echo every 20 ms; information only).

| Event | Longest gap |
|---|---|
| Planned (soft) switch, active to standby | 0.70 to 0.90 s |
| Planned switch back | 0.52 to 0.66 s |
| Hard failure of the active node (SW5), node dies (SW6, SW8) | 9.06 to 10.16 s |

The hard case was 12.5 s on the HTTP probe before 1.40.26 (run 574). The pivot no longer waits out the rate limit after a standby pivot (R-HA-25 d), which accounts for the 3.5 s saved.
What remains in the 9 to 10 s: fault detection +2 s, guard "peer silent" +5 s, VRRP master-down 3.6 s, then the pivot itself 1 to 2 s.
Candidates not built: VRRP advert 0.5 s, a shorter guard hold, a dead-peer fast path.

## Held connections, run 582 (35 000, one soft and one hard failover)

35 000 of 35 000 opened, 0 lost through both failovers (earlier: 5 000 lost 0, 20 000 lost 21, 50 000 lost 32 606). The cliff is therefore between 35 000 and 50 000.
The only failing check was conntrackd RSS growth on hosta, 11.37% over the run (54 060 to 60 208 kB), just above the limit; that is the sync cache filling with the held connections, not a leak finding.
Still to do: bisect between 35 000 and 50 000 and test conntrackd tuning (`DisableExternalCache`, buffers, `nf_conntrack_max`) at the cliff.
