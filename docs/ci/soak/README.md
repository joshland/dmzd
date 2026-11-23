# Soak reports

Built with `tools/soak_report.py` from fetched job logs (docs/ci/TESTING.md, "Reading a soak").

| Date | Run | Rig | Result |
|---|---|---|---|
| 2026-11-11 | 208 | rig-1, vip-ha, 120 min, 8 failovers | all jobs green; no RSS growth past 5 % outside conntrackd; no fd leak; memory available min 3.2 GB; conntrack peak ~21.6k of 262k |
| 2026-11-11 | 209 | rig-sa, shared-ha, 120 min, failovers on | all jobs green; same shape; memory available min 7.2 GB |

Finding to watch: conntrackd RSS grows 5 MB to 18-26 MB (+240 to +400 %) and averages 4-5 % of a CPU on both rigs. It follows the synchronised flow table (about 1 KB per entry at 20k entries) and the soak's rss check does not fail on it; a longer run with a flat conntrack count would show whether it levels off.
