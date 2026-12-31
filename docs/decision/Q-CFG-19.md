---
id: Q-CFG-19
title: "Configuration layout changes as schema migrations: one running schema_version, automatic application, and a pair that pauses its sync on a schema skew"
status: decided
raised: 2026-12-30
decided: 2026-12-30
decider: owner
blocks: []
spec: [docs/spec/config.md R-CFG-58 R-CFG-66, docs/spec/migrate.md R-MIG-21, docs/contracts/peer-sync.md, docs/spec/ha.md R-HA-31]
related: [Q-CFG-11, Q-CFG-12, Q-CFG-15, Q-CFG-17, Q-CFG-18, Q-HA-19]
issues: [16]
superseded_by:
kind:
---

# Q-CFG-19: Configuration layout changes as schema migrations

Decision: Yes: schema_version is a running serial (3 = Q-CFG-18's layout); migrations N to N+1, automatic at package upgrade; sync paused on a schema skew.

## Question

Since about 2.5.30 the layout of the two files changed several times (zone DHCP to `zones:`, `ha_timing`, `links` to node.yml, Q-CFG-18's
`ha_shared`), each with its own reading rule and its own way of moving the keys. The field units are in production. How are such changes rolled
out without breaking HA or the pair sync?

## Context

- Owner (2026-12-30): "We should have a dmzctl migrate upgrade [--check] to upgrade the configs as we make these changes.  The field units are
  in production for my test sites."
- Owner (2026-12-30): "ideally, starting with ~2.5.30 we should treat these changes like "schema migrations" and allow automated application
  of the updates.  We can have a GUI version as well, if needed, open an issue for cliff." (issue #16)
- Owner (2026-12-30): "We need a clear plan for dealing with the changes.  I don't want to have broken HA or broken sync.  I think we can warn
  that sync is broken due to version mismatch.  We have a master schema verison '2', we could serialize that into a general schema versioning."
- Failover (keepalived, conntrackd, the HA guard) never reads the other node's files; the pair sync carries only the shared sections
  (`firewall`, `vpn`, `dns`, `monitor`, `performance`, `time`), never node.yml, `ha_shared` or `schema_version` (peer-sync.md). The pair
  protocol already has an N/N-1 window that refuses the sync outside it (R-HA-31, cause `version-skew`, AL-HA-16).

## Proposal

1. **One running schema number.** `schema_version` is the configuration schema's serial: 1 the one-file layout, 2 the two files, 3 the
   layout of Q-CFG-18 (every earlier move included: zones' dhcp in `zones:`, `ha_timing`, `links` in node.yml, `ha_shared`). A later layout
   change takes the next number with its migration. dmzd knows the newest number it reads.
2. **Reading.** An older number is read as today and the doctor warns (`config.upgrade`); a newer one is refused before anything is applied
   ("written for schema N by a newer dmzd; this one reads up to M: upgrade dmzd"). 2.5.36 refuses 3 already ("must be 1 or 2").
3. **Migrations N to N+1.** Each checks the merged configuration is unchanged, keeps both old files and a restore point, logs itself
   (`/var/lib/dmz/migrations.log`) and stamps the new number in both files only when it has finished. A step that needs the admin's choice (a
   `links:` in dmzd.yml, R-CLI-123) stops, names its command and leaves the number. `dmzctl migrate upgrade --check` lists (exit 1 when
   something is pending), `dmzctl migrate upgrade` applies, `--auto` (the package's post-upgrade, beside `secret migrate`) applies the
   automatic steps and never fails the package transaction. The API (`GET /v1/config/migrations`, `POST /v1/config/migrations/apply`) for the
   page (issue #16).
4. **The pair.** Each sync answer carries the node's `schema_version` (an optional field; the pair protocol stays). Two nodes on different
   numbers do not sync: refused on both sides, cause `schema-skew`, AL-HA-16, the drift alarm held back; `dmzctl ha status`, the doctor and
   `GET /v1/status` say "sync paused: PEER is on schema N, this node on M: upgrade dmzd there". It resumes by itself when the numbers agree. A
   peer that sends no number (2.5.36) is schema 2.
5. **Rolling a pair forward.** The standby upgrades (migrates itself), the sync pauses with the warning, the active node upgrades, the sync
   resumes. HA runs throughout.
6. **Proof.** A test migrates every example from 2 to 3 and requires every rendered file byte for byte the same; the examples stay at 2 (the
   reading of old files stays tested). The bed: a pair on mixed schemas (failover works, the sync pauses with the warning, then resumes).

## Decision

Owner (2026-12-30), verbatim, to the proposal as written: "yes, and whatever we have pending if possible, we need to commnicate it to CLiff.  If
we ahve a nascent release which we're still testing locally, we should push it to a separate branch and notify cliff of the work."

The proposal, as written. Work still tested locally goes to a branch of its own, and Cliff is told on the issue.

## Actions

- [ ] R-CFG-67 (the schema serial, the reading rules), R-MIG-27 (the migrations and `migrate upgrade`), the sync gate in peer-sync.md and R-HA-31.
- [ ] The package post-upgrade scripts (Arch, Debian, RPM).
- [ ] The API for issue #16; a comment there when it lands.
