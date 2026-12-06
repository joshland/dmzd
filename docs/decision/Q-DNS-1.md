---
id: Q-DNS-1
title: "The apex of a registering domain gets NXDOMAIN"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md]
related: []
superseded_by:
---

# Q-DNS-1: The apex of a registering domain gets NXDOMAIN

## Question

The apex gets NXDOMAIN, not NODATA (dnsdist.py); resolvers that cache NXDOMAIN for the subtree (RFC 8020) would hide every lease name.

## Recommendation

NODATA.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Answer NODATA at the apex.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with golden changes
