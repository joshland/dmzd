---
id: Q-DNS-9
title: "A failed live reload leaves gateway.yml edited"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: []
related: [Q-DNS-5]
superseded_by:
---

# Q-DNS-9: A failed live reload leaves gateway.yml edited

## Question

When a live reload fails after `gateway.yml` has been edited, the file stays edited while the running service did not take the change. What happens to the file?

## Context

This record was rebuilt on 2026-11-10 (remediation item A-6). It was written on 2026-10-27 as Q-DNS-5, the same id that the lease-names record took on 2026-11-05, and
the file of the first one was overwritten. Only the row of the index survived; the options and the owner's words of the time are lost. Nothing in the repository cites
this decision by id: every `Q-DNS-5` in code, tests and specs means the lease-names record.

## Options

Not recorded.

## Decision

Owner (2026-10-27), as the index row recorded it: "Roll both back." The edit of `gateway.yml` and the reload are rolled back together.

## Actions

- [x] Find the requirement that carries this behaviour (the edit and reload flows of `dmzctl edit` and the apply timer, R-APPLY-52), cite `Q-DNS-9` there, or raise a record if the spec is silent. (R-APPLY-52 cites it (decision audit 2026-12-05))
