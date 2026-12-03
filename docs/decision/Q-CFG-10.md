---
id: Q-CFG-10
title: "One document for admins and another for the services: YAML plus JSON, and a standard shape"
status: decided
raised: 2026-12-03
decided: 2026-12-03
decider: owner
blocks: []
spec: [spec/config.md]
related: [Q-FW-17, Q-CFG-9, Q-API-1]
superseded_by:
---

# Q-CFG-10: Admin YAML, working JSON, and one standard shape

Decision: Option B: a `dmzctl fmt` that expands anchors and merge keys and shows a meaningful diff, and a derived strict JSON; the local box's config is split in two files (Q-CFG-11).

## Question

Owner (2026-12-03), verbatim: "We have more problems, we have local config and shared config.  The gateway.yml practice is an enforced schema. The admin wants to work in YML, the best operations internally are JSON.  We can more tightly enforce schema on JSON than YAML.  DO we want to split the config into a YAML for admins, backups, etc, and JSON for a source document for working services?" and "I also think that the ADmins may make many shapes fro the gateway.yml, but we should enforce some formatting standards - i.e. rewrite the docuemtn into our approved/standdard shape."

## Context

- The one source is `/etc/dmz/gateway.yml` (R-CFG-1), read by `internal/config` with YAML 1.1 semantics (`yaml11.go`, the PyYAML behaviour kept on purpose: yes/no/on/off, sexagesimal, merge keys and anchors). The schema is enforced by the validator and by `internal/config/schema_v2.json` (generated); `reference/gateway.schema.json` is the owner's schema for schema 1.
- YAML's looseness is where the defects were: `no` as a boolean, `1:30` as a number, a duplicate key, an anchor expanded differently by another reader. JSON has none of these; a JSON Schema check on it is exact.
- HA already splits the document by section: `firewall`, `vpn`, `dns`, `monitor`, `performance` are shared and pushed; `wan`, `lan`, `ha` are node-local (`SharedSections`, internal/api/sync.go). The sync sends section text and compares a digest of the parsed values, so the sections already travel as data.
- The admin edits by hand, with `dmzctl edit` or the web page; the documents carry comments and anchors that a rewrite would lose.

## Options

- A. Nothing: YAML stays the only document; add a `dmzctl fmt` that rewrites it into the standard shape (key order, indentation, quoting, one value form), keeping comments.
- B. A + a derived JSON: every validated apply writes `/var/lib/dmz/config.json` (the canonical, typed document, sorted keys, YAML 1.1 values already resolved, defaults not filled in) and the services, the sync and the plan hash read that. The YAML stays the admin's file and the backup; the JSON is never edited and is regenerated.
- C. JSON as the source and YAML as a view: `gateway.json` is authoritative, `dmzctl edit` shows YAML and converts back on save. Strict, but comments and anchors are lost and a hand edit of the source changes meaning.
- D. Two files by scope: `node.yml` (wan, lan, ha) and `shared.yml` (the shared sections), each with its own schema; both derive JSON as in B.

## Recommendation

B, with the formatter of A as its first step. It keeps what the admin works in, gives the services and the sync one strict document (the one the plan hash is taken from), and loses nothing: the JSON can always be rebuilt from the YAML. Rewriting the admin's file is the part to be careful with: `dmzctl fmt` only on request (never inside an apply), showing a diff, keeping comments, and refusing when it cannot keep them.

D is worth deciding separately, because it is where the local/shared split would show to the admin; I would not do it in the same step as B.

## Questions for the owner

1. B (derived JSON), C (JSON source) or A only?
2. The standard shape: is "key order as the schema lists it, 2-space indent, no anchors or merge keys in output, booleans as true/false, strings quoted only when needed" the shape, or do you want to define it?
3. May `dmzctl fmt` drop anchors and merge keys (it expands them), or must it refuse a file that has them?
4. Do you want D (two files) now, or only the derived JSON for the two scopes?
5. `reference/gateway.schema.json` is yours: a JSON-first schema for the derived document would be a new file under `reference/`, handed to you as a patch.

## Decision

Owner (2026-12-03), verbatim: "I like having a single file, but it means we're more vulnerable to write failures due to re-writing node and firewall at the same time.  How about node.yml and dmzd.yml?  node.yml can be written as soon as we have  takeover event. All of the common details will be held there.  We should also fully transition off of the v1 schema.  I think that removes all of the historical dependency on the golden schema.  We should also make a docs/snippets folder which will have a index of configuration exmaples.  q-cfg-10: we want the fmt command.  I like option B best, but splitting the interface config from the dmzd config for the local box. I think that fmt should expand anchors and merge keys, but if we're doing that, we need to present a meaningful diff to show the changes."

- Option B: a derived strict JSON for the services and the sync, and `dmzctl fmt` as the way to the standard shape.
- `dmzctl fmt` expands anchors and merge keys, and **must show a meaningful diff** of what it changed (not a byte diff of a reflowed file: the diff names each expanded anchor or merge and where it came from).
- Questions 2 (the shape) and 4 (D now) are answered by the split in [Q-CFG-11](Q-CFG-11.md): two files for the local box, `node.yml` and `dmzd.yml`. Question 5 (a JSON-first schema under `reference/`) goes with the end of schema 1, also Q-CFG-11.

## Actions

- [x] Owner picks B, wants `fmt`, expands anchors with a diff (2026-12-03).
- [ ] Spec: config.md (the derived document, its path, who reads it, `dmzctl fmt`).
- [ ] `dmzctl fmt` with a comment-keeping YAML writer and a table of before/after shapes; the derived JSON written by the apply, with a test that it round-trips to the same typed model.
