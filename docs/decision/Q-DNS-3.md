---
id: Q-DNS-3
title: "dnsdist before the first reload uses its default ACL"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md]
related: []
superseded_by:
---

# Q-DNS-3: dnsdist before the first reload uses its default ACL

## Question

dnsdist starting without a usable data file keeps its built-in default ACL until the first `dmzReload()`; the ACL also lacks `::1`.

## Recommendation

A loopback-only ACL in `dnsdist.conf`, including `::1`.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with golden changes
- [x] dmzd: R-DNS-3 and R-DNS-11 changed with 17 dnsdist goldens (2026-12-06), TestDnsdist_RDNS3_LoopbackACLFromTheStart, `dnsdist --check-config` on each
