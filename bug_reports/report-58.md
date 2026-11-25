# report-58: `dmzctl doctor` reports a 6in4 MTU defect from replies lost on a loaded path

- **Status:** fixed in 1.40.97 (rig proof pending: F, G, P, Q doctor checks on sa-a)
- **Found:** 2026-11-25, rig runs 808 (failover F/G) and 809 (perf P/Q), 1.40.96: `F.M.doctor.sa-a`, `F.F.doctor.sa-b`, `G.M.doctor.sa-a`,
  `P.M.doctor.sa-a`, `Q.M.doctor.sa-a` FAIL with exit 2: "mtu.internet ...: IPv6 over the 6in4 tunnel he-wan0: the largest DF packet that gets
  through is 1390 / 1429 / 1463" (AL-NET-3)
- **Area:** doctor (MTU checks)
- **Requirements:** R-DOC-2, R-DOC-4
- **Severity:** low: a false defect (exit 2, AL-NET-3) while the path is busy; the measured value differs from run to run and target to target

## What happens

The sweep sends one `ping -c 1 -W 1 -M do` per size and binary-searches. One lost reply during the search marks that size too big, so under the
F/G/P traffic the result lands anywhere below the tunnel MTU. The spread of values for one tunnel in one hour (1390, 1429, 1463) is loss, not a
path limit.

## Expected

R-DOC-2: the largest packet that gets an answer. A lost reply is not an MTU fault.

## Fix and test

A size that gets no answer is probed three times before it counts as too big; an explicit "message too long" or "packet too big" counts at once.
`TestSweep_RDOC2_LostRepliesAreNotTooBig` (a path losing every third or fourth reply, a path that drops oversized packets silently; fails on
1.40.96). A silent target now costs six probes instead of two (`TestSweep_RDOC2`). R-DOC-2's text says so.

## Related decisions

Q-NET-4.
