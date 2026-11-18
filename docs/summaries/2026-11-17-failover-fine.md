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
