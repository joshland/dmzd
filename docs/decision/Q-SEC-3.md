---
id: Q-SEC-3
title: "Where do the confined secret files live, and who moves the goldens?"
status: decided
raised: 2026-11-10
decided: 2026-11-11
decider: owner
blocks: [S-2 (path confinement; docs/dev/REMEDIATION_PLAN.md)]
spec: [security.md, validation.md, config.md]
related: [Q-SEC-2, Q-VAL-10]
superseded_by:
---

# Q-SEC-3: Where do the confined secret files live, and who moves the goldens?

## Question

Q-SEC-2 (A) confines every `*_file` key to its own per-kind directory, "e.g. `/etc/dmz/peer/`, `/etc/dmz/ha/`, `/etc/dmz/he/`". Every example, golden and error case
today names a flat path in `/etc/dmz/`: `ha.secret`, `ha-sync.key`, `he.secret`, `admin/peer.token`, `ospf.<x>.key`. Confinement makes all of them invalid, so
42 files under `reference/` (7 examples, 5 rendered goldens, 30 error cases) change, and every existing install's gateway.yml is refused after the upgrade
until its secret files are moved. Two things are not in Q-SEC-2: the exact directories and defaults, and who edits `reference/` (this session may not: the
attempt to rewrite those files was refused by the permission layer, as in Q-VAL-10).

## Options

- A. **Move the paths as proposed.** `ha.auth_pass_file` -> `/etc/dmz/ha/vrrp.secret`, `ha.sync_key_file` -> `/etc/dmz/ha/sync.key`,
  `wan.ipv6.tunnel.update.password_file` -> `/etc/dmz/he/update.secret`, `admin.peer.api_token_file` -> `/etc/dmz/peer/api.token`, OSPF `key_file` ->
  `/etc/dmz/ospf/<name>.key`; a value must be a file directly in its kind's directory (cleaned, no subdirectory, no `..`). The owner edits `reference/`
  (a one-line sed, listed in the record's actions), and a release note and `dmzctl doctor` finding tell existing installs to move their files. Cost: golden churn
  and an upgrade step.
- B. **Per-kind file names, not directories**, in `/etc/dmz/` as today (`ha.secret`, `ha-sync.key`, `he.secret`, `admin/peer.token`, `ospf.<x>.key`): no golden
  churn, no upgrade step; the confinement is a name pattern per kind. Cost: weaker than a directory (a pattern, not a boundary the file mode can protect), and it is
  not what Q-SEC-2 said.
- C. A, with the old flat paths accepted for one release with a warning. Cost: the hole stays open for that release.

## Recommendation

A. The directory is a boundary the installer can set to mode 0700, and it is what the owner wrote.

## Decision

Owner (2026-11-11), verbatim: "q-sec-3: I like options a.  If there is  migration script, it should move files during installation"

Option A. The secret files move to per-kind directories (`/etc/dmz/ha/`, `/etc/dmz/peer/`, `/etc/dmz/he/`, `/etc/dmz/ospf/`, mode 0700). The package ships a migration
that moves the existing files during installation and upgrade (and rewrites the paths in `/etc/dmz/gateway.yml`), so an existing install keeps working.

## Actions

- [x] The owner picked A (2026-11-11).
- [ ] (A, C) The owner edits `reference/` for the new paths (sed over `reference/examples`, `reference/golden`, `reference/golden_errors`) or lets a session do it.
- [x] Then S-2's confinement (R-SEC-41; the record said R-SEC-39 by mistake) is built (1.33.6; TestConfine_RSEC41, TestSecretFileConfinement_RSEC41); the rest of S-2 (the `admin` scope, the peer scope for key export) does not wait.
- [x] Migration at package install/upgrade (`dmzctl secret migrate`, also `dmzctl secrets migrate`, run from the package scriptlets): move, keep mode and owner, rewrite gateway.yml, idempotent (1.33.6; `internal/ctl/secret/migrate.go`, TestMigrate_RSEC41_*).
