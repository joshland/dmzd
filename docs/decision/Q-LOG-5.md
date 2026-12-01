---
id: Q-LOG-5
title: "The schema change for logging.ship.loki (and logging.journal.ram, logging.storage)"
status: decided
raised: 2026-11-30
decided: 2026-11-30
decider: owner
blocks: [R-LOG-13, R-LOG-14, R-LOG-15, R-LOG-16]
spec: [docs/spec/logging.md]
related: [Q-LOG-4]
superseded_by:
---

# Q-LOG-5: The schema change for logging.ship.loki

Decision: A: a top-level `logging` object (ship.loki, journal.ram, storage) is added to the schema.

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

Owner (2026-11-30), verbatim: "q-ai-2: option a; q-cfg-9: option a and you have approval to change the golden schema; q-log-4: option c; q-link-1: if systemd support lldp, let's use it; q-sec-7: accept the defaults you outlined.; q-rtg-5: gate owns the content" (the owner wrote "q-log-4"; asked which record was meant, the owner chose, verbatim: "Q-LOG-5 option A: add logging to the schema (Recommended)").

Option A: `logging` is added to the schema exactly as described above, under the same approval as Q-CFG-9 to change reference/gateway.schema.json.

## Actions

- [x] Owner extended `reference/gateway.schema.json` (option A, 2026-12-01); validator and model follow (R-LOG-13).
- Note (2026-12-01): validator (`checkLogging`) and model (`model.Logging`) are done and tested (R-LOG-13); the schema now has the `logging` object; make check passes.
