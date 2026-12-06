---
id: Q-VAL-6
title: "The 6in4 `local_ipv4` is not checked"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/07-ipv6.md]
related: []
superseded_by:
---

# Q-VAL-6: The 6in4 `local_ipv4` is not checked

## Question

`wan.ipv6.tunnel.local_ipv4` is parsed but not checked for unicast or for being a WAN address (old R-4.7).

## Recommendation

Check it.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Check that it is unicast and a WAN address.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with error goldens
- [x] dmzd: R-VAL-457 (2026-12-06), unit tested; no error golden added (writing under reference/ was refused by the session's permission check)
