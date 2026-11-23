---
id: Q-CFG-7
title: "Are YAML anchors and aliases allowed in gateway.yml?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [S-5 (docs/dev/REMEDIATION_PLAN.md)]
spec: [config.md, validation.md]
related: [Q-CFG-1, Q-CFG-6]
superseded_by:
---

# Q-CFG-7: Are YAML anchors and aliases allowed in gateway.yml?

## Question

dmzd expands YAML aliases with no limit. Should `gateway.yml` refuse anchors, aliases and merge keys, or allow them under a budget (review item S-5)?

## Context

- `internal/config/load.go` (`construct(n.Alias)`, `mappingPairs`) expands aliases recursively over a `yaml.Node` with no node budget.
- A ~1 KB "billion laughs" document sent to `POST /v1/validate` or `/v1/plan` (plan scope), by a peer to `sync/plan`, or to the MCP validate tool can
  exhaust the root daemon's memory.
- After the restart, `RecoverAtBoot` rolls back any pending apply. So a plan token can force a rollback.
- Phase 0 adds a node budget whatever this decides; this question is whether the feature stays at all.
- `gateway.yml` is written by people, `dmz-setup`, bootstrap and Terraform. No file in `examples/` or `reference/examples/` uses an
  anchor, alias or merge key (grep of 2026-11-09).
- `gateway.schema.json` (the standard, Q-CFG-6) cannot describe anchors either way.

## Options

- A. **Refused.** An anchor, an alias or a `<<` merge key is a config error naming the line. One error golden. Users who repeat blocks copy them.
- B. **Allowed under a budget.** Expansion stops with an error past a node count (for example 100 000) and a depth.

## Recommendation

A. It removes a parser feature that no current config uses, and it keeps the document what the plan shows: every value is written where it applies.

## Decision

Owner (2026-11-10), verbatim: "q-cfg-7: option 1 is best, we're notusing the feature and it's high risk"

Refused ("option 1" is option A). An anchor, an alias or a `<<` merge key in `gateway.yml` is a config error naming the line. The loader keeps a node budget as a second guard. One golden_errors case; config.md gains the requirement.

## Actions

- [x] Confirm no example or golden uses anchors (grep, 2026-11-09).
- [x] The owner picks (option A, 2026-11-10).
- [x] config.md requirement R-CFG-48 (built, Go tests, 1.33.2).
- [ ] A golden_errors case (a new file under reference/golden_errors/; the owner's step) and a DEVIATIONS row.
