---
id: Q-DNS-5
title: "A failed live reload leaves `gateway.yml` edited"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/06-dns.md, formula:docs/spec/13-cli.md]
related: []
superseded_by:
---

# Q-DNS-5: A failed live reload leaves `gateway.yml` edited

## Question

A failed live reload in `dmzctl dns override` restores the data file but leaves `gateway.yml` edited.

## Recommendation

Roll both back.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Roll both back.

## Actions

- [ ] Formula fix with a test
