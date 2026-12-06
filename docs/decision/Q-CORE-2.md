---
id: Q-CORE-2
title: "Which input document does the parity milestone read?"
status: decided
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md, formula:docs/spec/gateway.schema.json]
related: [Q-MIG-1]
kind: project
superseded_by:
---

# Q-CORE-2: Which input document does the parity milestone read?

## Question

Does dmzd start on today's `gateway.yml` or on the former platform spec's interfaces/zones/networks document?

## Recommendation

Today's `gateway.yml` unchanged (schema v1). The new document becomes schema v2 with a migration after parity.

## Decision

Owner (2026-10-26), verbatim: "ok"

Schema v1 is the parity input; its JSON Schema is `docs/spec/gateway.schema.json`. Schema v2 comes after parity (migration: Q-MIG-1).
