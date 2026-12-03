---
id: Q-CFG-11
title: "node.yml and dmzd.yml, the end of schema 1, and docs/snippets"
status: needs-discussion
raised: 2026-12-03
decided:
decider: owner
blocks: []
spec: [spec/config.md]
related: [Q-CFG-10, Q-CFG-9, Q-FW-17, Q-FED-4]
superseded_by:
---

# Q-CFG-11: node.yml and dmzd.yml, the end of schema 1, and docs/snippets

Decision: Direction given by the owner (two files, schema 1 retired, a snippets folder); the file contents and the migration are open.

## Question

Owner (2026-12-03), verbatim, in the answer recorded under [Q-CFG-10](Q-CFG-10.md): "I like having a single file, but it means we're more vulnerable to write failures due to re-writing node and firewall at the same time.  How about node.yml and dmzd.yml?  node.yml can be written as soon as we have  takeover event. All of the common details will be held there.  We should also fully transition off of the v1 schema.  I think that removes all of the historical dependency on the golden schema.  We should also make a docs/snippets folder which will have a index of configuration exmaples."

## What this means (my reading; to be confirmed)

- **Two files for the local box.** `node.yml`: what is true of this box and written once at the takeover event: the interfaces (`wan`, `lan` with their identities, addresses, MACs, VLANs), `ha` and the box's identity. `dmzd.yml`: what dmzd does with them: `firewall` (ports, NAT, policy, Q-FW-17), `vpn`, `dns`, `monitor`, `performance`, routing and the rest. The HA sync's shared sections (`SharedSections`, internal/api/sync.go) are then exactly `dmzd.yml`, and the node-local ones are `node.yml`: the file split is the scope split.
- **Why it helps the write failure.** An apply rewrites `dmzd.yml` only; `node.yml` is written at the takeover and changed rarely, so a failed or interrupted write cannot take the interface identities with it. Each file is still written by a temp file and a rename (as now), and a half-applied change touches one file.
- **Cross-file rule.** `dmzd.yml` names interfaces and addresses from `node.yml` (Q-FW-17's `on: wan.vip`); validation reads both, and the plan hash covers both. Renaming an interface in `node.yml` is a validation error until `dmzd.yml` follows.
- **The end of schema 1.** Every tool already writes schema 2 (R-CFG-55). Ending v1 means: the loader refuses a file without `schema_version: 2` (pointing at `dmzctl upgrade`, kept for one more line), `reference/gateway.schema.json` stops being a contract (the schema becomes the generated one, `internal/config/schema_v2.json`, and the derived JSON of Q-CFG-10), and the examples and goldens are written in schema 2 only. 12 of the 16 files in `reference/examples/` carry no `schema_version: 2` today.
- **docs/snippets.** A folder of small configuration examples with an index (`docs/snippets/README.md`), each one validated by a test so an example cannot rot. It is a fifth documentation folder; CLAUDE.md and AGENTS.md name four, so both change in the same commit.

## Questions for the owner

1. Which keys are in `node.yml`: the interfaces (`wan`, `lan`) and `ha` as in my reading, or also the host identity (hostname, the API listener, the management network)? "All of the common details" could mean either.
2. File names and paths: `/etc/dmz/node.yml` and `/etc/dmz/dmzd.yml`? And `gateway.yml`: read for one more line and split by `dmzctl upgrade`, then removed?
3. Is `node.yml` written by the takeover only (`dmzctl bootstrap` / the takeover script), and edited by `dmzctl edit node` afterwards, never by an apply?
4. Schema 1 and the owner's files: `reference/examples/`, `golden/`, `golden_errors/` and `gateway.schema.json` are the owner's (CLAUDE.md). Rewriting them to schema 2 and splitting each example into the two files is a large change to files I may not edit; I would prepare it as a patch under `reference/` for you to apply (as Q-CFG-9). Is that right, or do you lift the rule for this change?
5. Should the existing field unit's `gateway.yml` be split in place by an upgrade command at the next apply (with a backup of the old file), or by hand?

## Recommendation

Do it in this order, each step shippable: (1) `dmzctl fmt` with the diff and the derived JSON (Q-CFG-10, no change to what an admin has); (2) docs/snippets with its test; (3) the loader reading two files with `gateway.yml` still accepted and split by `dmzctl upgrade`; (4) schema 1 refused and the reference files moved. Steps 3 and 4 wait for the answers above.

## Decision

Not decided in detail. The direction is the owner's words above.

## Actions

- [ ] Owner answers the five questions.
- [ ] Step 2 now (does not wait): docs/snippets and its index.
- [ ] Spec: config.md (the two files, the cross-file rule, the end of schema 1); `dmzctl upgrade` splits.
