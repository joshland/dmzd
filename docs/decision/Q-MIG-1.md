---
id: Q-MIG-1
title: "v1 to v2 migration: a Python importer or a dmzd migration?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [schema v2]
spec: [formula:docs/PLATFORM-SPEC.md 3]
related: [Q-CORE-2]
superseded_by:
---

# Q-MIG-1: v1 to v2 migration: a Python importer or a dmzd migration?

## Question

Schema v2 (interfaces, zones, networks) comes after parity. Who converts a v1 `gateway.yml`?

## Options

- A Python importer, testable against the formula and the rig before dmzd exists.
- A dmzd migration, written once in the language that stays.

## Recommendation

A dmzd migration with golden tests (v1 in, v2 out, and both render the same files). v2 is not needed before parity, so a Python importer would be written twice.

## Decision

Owner (2026-10-27), verbatim: "recommendations acceptable"

A dmzd migration with golden tests. No Python importer.

## Actions

- [x] PLATFORM-SPEC decisions table and section 3 updated (done 2026-10-27)
