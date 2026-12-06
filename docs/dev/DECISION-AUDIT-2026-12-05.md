# Decision audit, 2026-12-05

Owner's request (2026-12-05): "We need to update the spec's against the decisions that we have made, and we need to ensure that there is actual code
cited for these changes. If there are entirely superseded decisions, we need to archive them. 1. update specs based upon our evolution. 2. housekeeping
on the decision archive. 3. the citations can be in an INDEX.tsv or INDEX.xlsx in the spec folder, or you can create links/notes in the spec files themselves."

The audit is repeatable: `python3 tools/gen-index.py --audit` prints its three lists from the generated indexes ([INDEXES.md](INDEXES.md)). Numbers below
are from the start of the audit and from its end.

## The tooling

- `docs/spec/INDEX.tsv` has a `code` column: the count, then every production file (Go outside tests, scripts, units, packaging) that cites the
  requirement as `R-ABC-n`. It is the answer to "where is this built".
- `docs/decision/INDEX.tsv` has `cited_by` (the requirements that cite the record; `not-built` when [not-built.md](../spec/not-built.md) lists it;
  `project` for `kind: project`), `open_actions` and `superseded_by`. Records in `docs/decision/superseded/` are read too.
- `tools/specgate.py` accepts a decision id whose record is archived.

## 1. Decided records that nothing carried: 93 at the start, 0 at the end

| What was found | Records | What was done |
|---|---|---|
| The requirement existed and did not cite the record | Q-ALERT-1, Q-API-2, Q-APPLY-2, Q-APPLY-3, Q-APPLY-9, Q-CFG-1, Q-CFG-2, Q-CFG-6, Q-CFG-8, Q-CFG-9, Q-CLI-1, Q-CLI-2, Q-CLI-6, Q-CLI-7, Q-CLI-8, Q-CLI-10, Q-CLI-11, Q-CLI-12, Q-CLI-20, Q-CORE-3, Q-DNS-1, Q-DNS-7, Q-DNS-9, Q-DNS-12, Q-FW-1, Q-FW-3, Q-FW-5, Q-FW-8, Q-FW-9, Q-FW-10, Q-FW-14, Q-HA-31, Q-HA-40, Q-HA-43, Q-MIG-2, Q-NET-1, Q-NET-2, Q-RTG-4, Q-V6-1, Q-VAL-1, Q-VAL-2, Q-VAL-4, Q-VAL-5 | the id added to the requirement's status parenthesis (R-ALERT-7, R-WEB-1, R-APPLY-15/18/21/40/48/52/53, R-VAL-2/6/16/21/22/328, R-CFG-3/4, R-FW-38/41, R-CLI-4/18/28/30/37/72/101, R-DNS-12, R-DNSN-4, R-NAT-1/2/3/4/7, R-VPN-15, R-SW-11/36/47, R-HA-48/49, R-MIG-6/10, R-SEC-27); R-NAT-3 gained the text of `to` and `static_ports` (Q-FW-9, Q-FW-10), which the renderer had and the spec did not |
| Built, with no requirement at all | Q-HA-7 (`dmz-client watch`), Q-CLI-12 and Q-CLI-13 (`dmzctl bootstrap`), Q-CLI-14 (the doctor's HA baseline), Q-MIG-1 (`dmzctl migrate upgrade`) | new requirements R-CLI-102, R-CLI-103, R-DOC-12, R-MIG-21 with their tests; `migrate upgrade` cited an undefined `R-UPG-1` (the spec gate checks only defined areas, so it never failed): the code and its tests now cite R-MIG-21 |
| Decided and never built: the only action was a change to the formula, or the spec change was never made | Q-DNS-2, Q-DNS-3, Q-VAL-6, Q-V6-3, Q-NET-3, Q-VAL-8, Q-VAL-9, Q-FW-6, Q-NET-9, Q-WEB-12, Q-WEB-11, Q-ALERT-1 (and Q-FEAT-1's override) | a "Decided, not built" table in [not-built.md](../spec/not-built.md), one row each: what was decided, what dmzd does instead. Each is built through its own requirement and test before its row goes |
| About the project, carried by no requirement by nature | Q-CORE-2, Q-CORE-5, Q-CORE-7, Q-REPO-1 to 3, Q-RIG-1, Q-RIG-3, Q-RIG-4, Q-PKG-2 to 7, Q-FED-2, Q-FED-5 to 7, Q-PAR-1, Q-CLI-4, Q-CLI-9, Q-APPLY-7, Q-APPLY-8, Q-LEASE-4, Q-FEAT-2 | `kind: project` in the front matter |
| Entirely superseded | the seven below | archived |

## 2. Superseded records, archived in [../decision/superseded/](../decision/superseded/)

| Record | Superseded by | Why |
|---|---|---|
| Q-DHCP-3 | Q-DHCP-4 | K2 was tried before it was built and does not work with Kea's raw sockets |
| Q-VAL-7 | Q-FEAT-1 | the same day, dmzd allowed static extra addresses on a DHCP WAN as an admin override; the refusal survived only in the formula |
| Q-APPLY-4 | Q-HA-38 | the coordinated apply it deferred came as the pair document |
| Q-CORE-1, Q-RIG-2, Q-SCOPE-2, Q-DNS-4 | owner, 2026-11-09 (commit 2dd9dcf6) | the formula is deprecated: parity with it, its harness, fixes in it and its plans are void |

Each keeps its text, gets `status: superseded`, `superseded_by:`, a `> **Superseded**` line and its open actions marked void; its row moved to the
Superseded table of [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md). Partly replaced records stay where they are: Q-CORE-4 (the guard part reversed by Q-HA-18,
annotated), Q-WEB-4 (replaced for the device target by Q-WEB-12), Q-PAR-1 (one point by Q-FW-7), Q-PKG-6 (refined by Q-PKG-7), Q-CORE-2 (until Q-CFG-11
step 4 ends schema 1).

## 3. Open actions: 326 in 176 records at the start, 261 at the end

- 29 actions whose subject was the formula marked void (the formula is deprecated, owner 2026-11-09); the dmzd half of a mixed action (Q-FW-4) stays.
- Actions verified done in this audit ticked with their evidence: Q-APPLY-2, Q-APPLY-3, Q-CFG-1, Q-CFG-2, Q-DNS-9, Q-FW-3, Q-FW-5, Q-CLI-21 (two),
  Q-HA-18 (Q-CORE-4 annotated). Q-REPO-3's banner rename was done in 8dc50bf (GOLDEN-CHANGES row); CLAUDE.md's line that "some rendered text still
  says Generated by dmz-formula" was stale (no golden contains it) and is corrected.
- Annotated, still open: Q-HA-44 (rig run 1259 carried a UDP keepalive through a shared-WAN failover and takeback with no entry without NAT; the source
  port and the frames between the nodes are not checked yet), Q-CLI-11 (R-CLI-28 has no `--from`), Q-DNS-2 (tracked in not-built.md).
- The rest are real work (rig proofs, builds, owner answers) or old actions that this audit did not verify; `--audit` lists them by record.

## 4. The spec brought up to the evidence

The phase I rig checks that 17 requirements named as "written 2026-12-01, not yet run" ran on 2.1.15 in runs 1257 (rig-1, 163 checks, none failed) and
1259 (rig-sa, 144 checks, none failed). Each requirement now says on which rig its checks passed, or which check was skipped there (R-AI-10, R-API-18 to
23, R-CLI-87, R-DHCP-15, R-NAT-8 to 10, R-FW-41, R-LINK-11, 13, 14, 15). R-NAT-8 and R-NAT-9 passed on the shared-WAN pair (rig-sa): the first rig proof
of the UDP fix of report-84 and Q-HA-44 on that topology.

## 5. Code citations

At the start, 216 built requirements were cited by no production code (most of them inherited from the formula with golden evidence; the code existed
without the `// R-...` comment the code rules ask for). The pass and its result are in the next section of this file.
