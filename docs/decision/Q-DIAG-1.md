---
id: Q-DIAG-1
title: "A diagnostic report tool with an anonymize mode"
status: decided
raised: 2026-11-11
decided: 2026-11-11
decider: owner
blocks: []
spec: [docs/spec/cli.md R-CLI-41, R-CLI-42, R-CLI-43]
related: [Q-LOG-2, Q-AI-1]
superseded_by:
---

# Q-DIAG-1: A diagnostic report tool with an anonymize mode

## Question

Real-world hardening (the readiness verdict, the impact class, performance) needs hardware and runtime detail from real machines, and posting it must not leak identities.

## Decision

Owner (2026-11-11), verbatim: "We should make a diagnostic tool for collecting as much hardware detail as possible, and it should have a \"anonymize report\" mode to strip mac addresses, IP address, etc. we should gather interface counters and stats, memory stats, CPU timing history, interrupt details, sysctls, etc."

`dmzctl diag [--anonymize]`, planned in docs/dev/design/diag-report.md. The defaults for the anonymizer (vendor prefix kept, private ranges mapped, a fail-closed leak scan) are proposed there and are open to the owner.

## Actions

- [x] Plan and spec written (R-CLI-41 to 43, planned).
- [ ] Build in the order of the plan: collector, anonymizer with the leak scan, sampled rates, MCP tool.
- [x] The anonymizer: internal/anon with the leak scan (R-CLI-42, built, gap), 2026-11-11.
- [x] The collector: `dmzctl diag` (R-CLI-41, built, gap), 2026-11-11, with sampled rates and the leak scan wired in.
- [ ] A rig block that runs `dmzctl diag --anonymize` on a real node and checks the archive; the rig's output becomes the anonymizer's test corpus. Then the MCP tool (R-CLI-43).
