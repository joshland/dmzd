---
id: Q-RIG-3
title: "Rig phases V and W fail with dmzd: what is wrong with the rig's VLAN path, and what clears hostb's conntrack entries?"
status: decided
raised: 2026-10-28
decided: 2026-11-13
decider: owner
blocks: []
spec: [formula:docs/ci/TEST-PLAN.md, formula:docs/spec/10-ha.md, formula:docs/spec/11-shared-wan.md]
related: [Q-RIG-1, Q-RIG-2, Q-PAR-1, Q-LEASE-3]
kind: project
superseded_by:
---

# Q-RIG-3: Rig phases V and W fail with dmzd

Decision: Closed. V passed (run 247); W's conntrack fault is logged as I-1 and treated as fixed until it is seen again.

## Question

On 2026-10-28 (rig runs 124 to 144) two phases of the parity suite failed with dmzd:

- **V (VLAN, IPv6, counters):** 20 checks and 4 errors failed, identically with the formula's own Ansible apply (control run 129). Tagged frames from cli1 never reached hosta's `ens19`: a fault in the rig's VLAN path, not in dmzd.
- **W (shared-WAN HA, scenario SW12):** intermittently, hostb's barrier reply from the coordinator was dropped by its own firewall because its conntrack entry for the flow had been deleted by some userspace process (a burst of `[USERSPACE]` destroys seen with `conntrack -E`). Not found: which process, and whether dmzd causes it.

The question to the owner: check the hypervisor side for V, and what "green" means for parity given an intermittent W.

## Decision

Owner (2026-11-13), verbatim, on the conntrack half: "log the conntrack problem in an intermittent log - we treat it as 'fixed' until we see it again."

Owner (2026-11-13), verbatim: "1. yes, close q-rig-3"

- **V:** the rig's VLAN path was fixed by the owner; phase V passed in run 247 (147 PASS, 0 FAIL).
- **W:** not a gate. The fault is entry **I-1** in [docs/ci/INTERMITTENT.md](../ci/INTERMITTENT.md) (what was seen, what is known, what to capture if it returns); it is treated as fixed until it is seen again. Phase W has passed since (runs 197 and 234 on rig-sa).
- **No open action here.** If I-1 returns, the next step is in I-1 (a kprobe on `nf_ct_delete` with the caller's name; check whether the deleter is dmzd, R-HA-14).

## Evidence

The full record as it stood on closing (the failing checks, the captures, the run table, the ruled-out causes, the race hypothesis, the options V1 to V3 and W1 to W5): [old-docs/Q-RIG-3-evidence-2026-10.md](../old-docs/Q-RIG-3-evidence-2026-10.md). It is history; nothing in it is a requirement.

## Actions

- [x] Owner fixed the VLAN path; V green (run 247).
- [x] The conntrack fault logged as I-1.
- [x] Owner closed the record (2026-11-13).
