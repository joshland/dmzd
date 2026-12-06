---
id: Q-VAL-9
title: "Name collisions after normalisation"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md, formula:docs/spec/08-vpn.md, formula:docs/spec/09-bird.md]
related: []
superseded_by:
---

# Q-VAL-9: Name collisions after normalisation

## Question

Tunnels `wg-r0` and `wg_r0` both validate but render two `src_wg_r0` sets, and nft refuses the ruleset. BIRD peer names may collide the same way. `he-<wan.name>` has no 15-character check.

## Recommendation

Validate the normalised names and their lengths.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Validate normalised names for collisions and interface-name lengths.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with error goldens
- [x] dmzd: R-VAL-456 (2026-12-06), unit tests in internal/validate/twice_test.go; no error golden yet (writing under reference/ was refused by the session's permission check)
