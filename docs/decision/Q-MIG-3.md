---
id: Q-MIG-3
title: "Migrating a pfSense config, and posting an OPNsense or pfSense config into webbs"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: []
spec: [docs/spec/migrate.md R-MIG-1, R-MIG-2, docs/spec/cli.md]
related: [Q-MIG-2, Q-API-2, Q-SEC-1]
superseded_by:
---

# Q-MIG-3: Migrating a pfSense config, and posting a config into webbs

## Question

The owner asked (2026-11-16) for "a means to allow the admin to post a opnsense or pfsense config that they're migrating to dmzd". Two parts:

1. **pfSense.** The migrator (R-MIG-1 to 10, `internal/migrate/opnsense`) reads OPNsense only. pfSense is named nowhere in the code or the spec. Should it read pfSense backups too?
2. **Posting.** The admin uploads the backup into `webbs` (Q-API-2), which runs the migrator and shows the report. Today the migrator is a CLI (`dmzctl migrate opnsense --in config.xml`) that the admin runs on a file already on the box.

## Context

- pfSense and OPNsense both export a `config.xml`, descended from the same pfSense base. The root element differs (`<pfsense>` or `<opnsense>`), and several sections differ in detail: the CARP and gateway naming, the DHCP and Unbound sections, and the NAT and filter rule shape.
- The migrator is offline and read-only, and it copies no secret (R-MIG-1, R-MIG-2). A backup holds the CARP, sync, broker and VPN passwords and certificates, so an upload carries secrets.
- No pfSense export exists in the repo as a fixture. The OPNsense migrator's golden tests run on fixtures the repo has; a pfSense one needs a real export from the owner, with the secrets removed or fake.
- Q-API-2 decided `webbs` runs on the box as a regular user, on port 8444, with a code typed by hand. An upload goes through that listener, so its address (Q-API-2 open item) also sets how a backup reaches the box.

## Options

**Part 1, pfSense**

- **A.** OPNsense only; pfSense stays out of the migrator until a fixture is supplied. Smallest change; the migrator's report says a pfSense root is refused.
- **B.** Add pfSense to the same migrator. The root element picks the flavour; the sections that differ get their own tests and fixtures. Needs a real export.
- **C.** Both now, with a pfSense fixture from the owner before the code is written.

**Part 2, posting**

- **i.** Upload in the `webbs` page: a file input, the file read into memory, never written to disk, dropped after the conversion; a size limit (for example 16 MiB). The report and the draft are shown on the page and written to the local folder.
- **ii.** CLI only: the admin copies the file to the box and runs `dmzctl migrate`. No web upload; the page only reads the report.
- **iii.** Both: the upload in the page and the CLI path, sharing one conversion.

## Recommendation

**C for part 1, once the owner supplies a pfSense export with its secrets removed; iii for part 2.** The upload stays in memory and is never logged or echoed, the report names no secret (R-MIG-2), and the draft goes through the same validate and install-offer steps as a hand-written one. Until the pfSense fixture exists, the migrator refuses a `<pfsense>` root with a clear message rather than guessing.

## Decision

Owner (2026-11-16), verbatim: "pfsense must bein the next release. but option A"

What it means, and why it is not yet a decision: "pfsense must be in the next release" is clear. "but option A" is not, because option A in part 1 is "OPNsense only; pfSense stays out of the migrator until a fixture is supplied", which is the opposite of shipping pfSense. The owner is asked which reading is meant. Until then the migrator refuses a `<pfsense>` root, as the Recommendation says.

**pfSense, decided 2026-11-16 (later).** The owner supplied a real export ("pfsense sample in samples/pfsense"), which is what option C (fixture first) waited for, and said earlier that "pfsense must be in the next release". Taken as: pfSense is in the migrator, option C, with a synthetic fixture in the repository (the real export holds a customer's addresses and stays in the git-ignored `samples/`). Built as R-MIG-11 in 1.40.4: the migrator already read the shared sections; the real export crashed it (a pfSense root has no `<OPNsense>` section) and broke validation on dotted VLAN device names, digit-leading zone names, a WireGuard device assigned as an interface, and gateways and aliases kept as root elements. If the owner meant the other reading of "but option A", say so and this is reverted.

**Posting into webbs, decided.** Owner (2026-11-16), verbatim: "the migrator on the cli can work as before without concern.  This should remain.  Webbs should never transfer the files to server.  WASM solution is acceptable". The migrator runs in the browser as WebAssembly (R-WEB-16); the `dmzctl migrate` path is unchanged; the export is never uploaded. The earlier "strip in the browser, send the stripped file" plan (R-WEB-10) is superseded.

## Actions

- [x] (answered by the sample, see Decision) Owner: "option A" conflicts with "pfsense must be in the next release". Which is meant: (1) pfSense in the next release, with option C (fixture first), or (2) pfSense in the next release, option B (same migrator, no fixture gate), or (3) pfSense out for now, option A?
- [x] Owner: a pfSense `config.xml` export as a fixture (secrets removed or replaced by fake values), or confirm that the OPNsense fixtures are enough for now.
- [ ] Owner: the upload (i, ii or iii) and the size limit.
- [ ] When decided: spec requirements in `docs/spec/migrate.md` with named tests, the upload limit and no-disk rule in `docs/spec/cli.md`, and the `docs/dev/PLAN.md` entry.
