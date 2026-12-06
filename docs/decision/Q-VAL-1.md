---
id: Q-VAL-1
title: "An empty file"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md]
related: []
superseded_by:
---

# Q-VAL-1: An empty file

## Question

An empty file loads as `{}` in `dmzctl` but as `None` in the role and in `dmz-setup --validate`, so the error lists differ (common.py:51, dmz_render.py:143).

## Recommendation

Load the same way everywhere.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

One loader; an empty file gives the same errors in every entry point.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with an error golden
