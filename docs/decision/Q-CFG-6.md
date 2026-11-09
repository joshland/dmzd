---
id: Q-CFG-6
title: "Is the JSON Schema the standard for null and string typing?"
status: decided
raised: 2026-11-09
decided: 2026-11-09
decider: owner
blocks: []
spec: [config.md]
related: [Q-CFG-2, Q-CFG-3]
superseded_by:
---

# Q-CFG-6: Is the JSON Schema the standard for null and string typing?

## Question

R-CFG-3 said it was "an open question for the owner" whether a key set to null behaves as absent (the lenient reading) or is an error, as the JSON Schema says.

## Context

Q-CFG-2 (2026-10-27) already decided "refuse nulls". The spec text had not caught up.

## Recommendation

Keep the schema as the standard: null is refused for every key, and a scalar that must be a string (an integer hostname, domain or peer name) must be a string.

## Decision

Owner (2026-11-09), verbatim: "r-cfg-3: open to argument, but I think the schema is good as a standard"

The JSON Schema is the standard; null is an error at every key. The owner is open to argument, so a later case for leniency can reopen it.

## Actions

- [x] docs/spec/config.md: R-CFG-3 no longer calls it open.
