---
id: Q-LOG-5
title: "The schema change for logging.ship.loki (and logging.journal.ram, logging.storage)"
status: open
raised: 2026-11-30
decided:
decider: owner
blocks: [R-LOG-13, R-LOG-14, R-LOG-15, R-LOG-16]
spec: [docs/spec/logging.md]
related: [Q-LOG-4]
superseded_by:
---

# Q-LOG-5: The schema change for logging.ship.loki

## Question

Q-LOG-4 decided the keys `logging.ship.loki`, `logging.journal.ram` and `logging.storage`. `reference/gateway.schema.json` has `additionalProperties: false` at the top level and no
`logging` object, so the validator rejects the key and the owner's file is the only gate. May the schema gain a top-level `logging` object?

## Options

- A. Add `logging` to the schema exactly as below (recommended). Optional, absent means standalone (no shipping), so every existing example and golden stays valid.
- B. Put the key under an existing object (`monitor.ship_loki`). No new top-level key, but it breaks the name the owner approved in Q-LOG-4.
- C. Keep the shipper configuration outside `gateway.yml` (a file in /etc/dmz). It needs no schema change, but a second place to configure, and not in `dmzctl export` or the plan.

## Recommendation

A. Proposed fragment (`logging`, `additionalProperties: false`):

- `ship.loki.url` (string, `http://` or `https://`, required when `loki` is present);
- `ship.loki.credentials_file` (string, absolute path; a JSON file Vector reads with its `file` secret backend, keys `user` and `password`; never in `gateway.yml`);
- `ship.loki.tenant` (string, `[A-Za-z0-9_.-]{1,150}`, sent as `X-Scope-OrgID`);
- `ship.loki.labels` (object of string to string; keys `[a-z_][a-z0-9_]*`, not `node`, `unit`, `tag`, which dmzd sets);
- `ship.loki.buffer_mb` (integer, 0 or 256 to 4096; 0 is a memory buffer).

`logging.journal.ram` and `logging.storage` are separate steps of Q-LOG-4 and keep their own schema change; this record covers `ship` only.

## Decision

Open.

## Actions

- [ ] Owner: extend `reference/gateway.schema.json` (option A), then the validator and model field follow (R-LOG-13).
