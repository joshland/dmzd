# report-100: one failed tunnel-key pull on the backup stays a doctor defect (AL-HA-16) although the node holds every tunnel's key

- **Status:** fixed in 2.1.20 (Q-HA-45: AL-HA-16 for keys and the doctor's defect only while a key is missing; a failed pull retries with backoff); rig check pending
- **Found:** 2026-12-05, rig run 1260 (rig-failover-suite, phases F and G on the mesh), 2.1.16
- **Area:** HA peer sync (`internal/api/tunnelkeys.go` PullTunnelKeys, `RecordSync("keys")`), doctor row `ha.sync keys` (`internal/ctl/doctor/doctor.go`)
- **Requirements:** AL-HA-16, the peer-sync contract (section 4, the key pull), Q-HA-12 (a clear message for a sync failure)
- **Severity:** low: the box works; every doctor run on the node exits 2, which hides a real defect and fails the rig's doctor checks.

## What happens

`TEST F.M.doctor.sa-b`, `F.F.doctor.sa-b`, `G.M.doctor.sa-b`, `G.G.doctor.sa-b` FAIL, all with the same text:

    ha.sync keys: This node could not pull the tunnel keys from the primary: the peer cannot be reached (...)

sa-b's site tunnels carry traffic in both failovers (every irtt stream of the run PASS, the new master sa-b forwards them), so it has the keys: the
mesh harness gives them to the secondary before its first apply (the lab shortcut, suite_m `M.keys-first`). One automatic pull attempt failed while
the primary was not reachable, `RecordSync` stored it in the sync state file, and nothing replaces that record except a later successful pull, which
nothing triggers once the keys are in place.

## Expected

The doctor reports what is wrong now: a failed key pull is a defect while this node lacks a key for a tunnel the primary has; once it holds them all
(by a pull, by `dmzctl ha pair`, or by hand), the old failure is history, at most a warning with its time.

## Fix candidates

- the pull, when it finds nothing to take (every tunnel already has a key), records success;
- the doctor shows `ha.sync keys` as a defect only when a configured tunnel has no key on this node, else a warning naming the time of the failure.

## Related

report-79, Q-HA-12, Q-HA-38, run 1260.
