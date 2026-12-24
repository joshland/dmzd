# dmzd

OpenCode reads [AGENTS.md](AGENTS.md), a copy of this file that differs only in this line. Change both in the same commit.

dmzd is a firewall/router configuration daemon for Linux, written in Go. One daemon, `dmzd`, renders and applies a firewall/router configuration; `dmzctl` is its CLI, `dmz-client` the VPN client helper, `dmzd-witness` the optional HA lease witness. Licence: GPL-2.0-only.

## Where the contract is

dmzd is its own project. The formula it grew from (`../dmz-formula`, an Ansible + Python essay and experiment) is **deprecated and not a reference**: nothing here reads it, runs it, compares against it or waits for it. Do not look there for behaviour; the spec below is the contract.

| What | Where |
|---|---|
| **The spec**, area by area, with requirement ids `R-<AREA>-n` | [docs/spec/](docs/spec/) (README: conventions), checked by `tools/specgate.py` in `make check` |
| **Communication contracts** (every interface between components or nodes: message, transport, authority, failure behaviour) | [docs/contracts/](docs/contracts/) |
| Owner decisions (`Q-<AREA>-n`) are history; a decision is done when the spec change it names is made | [docs/decision/](docs/decision/), [docs/dev/OPEN-QUESTIONS.md](docs/dev/OPEN-QUESTIONS.md) |
| Where dmzd's output differs from the goldens that were inherited | [docs/dev/DEVIATIONS.md](docs/dev/DEVIATIONS.md) |
| Every other document, by guide and priority | [docs/README.md](docs/README.md) |

**Documentation layout** (owner, 2026-11-22; `docs/snippets/` added 2026-12-03 for configuration examples, with an index). Every guide is in one of four folders: `docs/install/`, `docs/admin/`, `docs/dev/`, `docs/ci/`. `docs/spec/`, `docs/contracts/` and `docs/decision/` stay where they are. Open field symptoms not yet understood are in `docs/investigation/` (owner, 2026-11-30), one `INV-<n>` file each, until they become a bug report or are closed. A new document goes into one folder and gets a row in [docs/README.md](docs/README.md), never loose in `docs/`.

**The archive is isolated** (owner, 2026-11-22). `docs/old-docs/` holds history: point-in-time reports, superseded specs, directions that are neither built nor planned. Do not read it for behaviour or plans; open a file there only when a task needs the history behind something (a decision record or bug report cites it, or the owner asks). Only decision records, bug reports and summaries may cite it; the spec gate refuses a reference from a guide, the spec, code or a workflow, and searches skip it (`.ignore`). Move a document there when it stops describing the current or the next state.

The repository is public: field unit details (domains, user names, addresses, exported configs) stay out of committed files; `samples/` and `bug_reports/dmzd-*.yml` are git-ignored for that.

## The goldens

`reference/` is dmzd's golden test data (inherited once, now dmzd's own): `examples/`, `golden/` (rendered files and `plan.json` per example), `golden_errors/` (`<case>.yml` in, `<case>.errors` out) and `gateway.schema.json`. When a decision changes dmzd's output, change the golden in the same commit and put the difference in [docs/dev/DEVIATIONS.md](docs/dev/DEVIATIONS.md) with the decision id. The rendered banner is the single word `dmzd` (Q-REPO-3, 8dc50bf); a change to golden text such as the banner is made only by a decision, in one commit with every golden.

### Changing the goldens (owner, 2026-11-10)

- **Allowed:** files under `reference/` (`golden/`, `golden_errors/`, `examples/`, `gateway.schema.json`) may be edited (owner, 2026-12-05: "Remove the rule about the reference/examples golden/ and golden_errors and gateway.schema.json. The rules served their purpose and they're only confusing now."). The rules below on how a golden is produced and logged stay.
- **Produced, never hand-written.** A golden file is written by dmzd's own renderer from the typed model, through the golden harness, never by hand or by patching text. If no update path exists for a file, build one first (in `internal/golden`, with `make golden-update`), and say which path wrote the files.
- **A test first.** Every golden change comes with a test that names the requirement (`TestHold_RFW6_...`) and checks the property itself (the meter is there, the port is gone), not only the bytes. The test must fail on the old output. A golden diff that no named test explains is not committed.
- **Exactly the expected diff.** Regenerate every example. The set of changed files must be the set the change predicts, and the review says so ("18 hold files, nothing else"). Where a validator exists (`nft -c`, `kea-dhcp4 -t`, `keepalived -t`, `bird -p`), run it on the changed files and say so.
- **Logged and referenced.** The golden change is in the same commit as the code that causes it, never folded into an unrelated commit. That commit:
  - gets a row in [docs/dev/GOLDEN-CHANGES.md](docs/dev/GOLDEN-CHANGES.md) (commit, ids, files, review);
  - gets a row in docs/dev/DEVIATIONS.md when the output differs from the inherited goldens;
  - has a message that names the decision, bug report or remediation id.
- **Short review.** The commit message body ends with a `Golden review:` section of a few lines: what changed in each kind of file, why it is right (the R-id), the test that proves it, and the file count.

## Rules for code

- Go as in `go.mod`; the standard library first. A new dependency needs a reason in [docs/dev/DEPS.md](docs/dev/DEPS.md) (what, why, what the alternative was).
- Every Go file starts with `// SPDX-License-Identifier: GPL-2.0-only`.
- Cite requirement ids in comments and test names where the code implements one (`// R-FW-6`, `TestHold_RFW6_LanExcludesUnderlay`). Do not cite old "SPEC 9.x" numbers in Go; rendered text that contains them is golden content and stays byte-for-byte.
- Rendered output comes from typed models, never by string-patching a previous output.
- Tests are table-driven. Golden tests compare bytes and report the first differing line. `make check` (gofmt, vet, staticcheck, tests with `-race`, the spec gate) passes before every commit.
- No behaviour without a requirement. If the spec is silent or ambiguous, raise a decision record.

## Questions for the owner

Agents survey decisions and requirements through docs/decision/INDEX.tsv and docs/spec/INDEX.tsv (generated, `make index`) and open a full record only when a line is relevant. The spec index's `code` column names the production files that cite each requirement; `python3 tools/gen-index.py --audit` lists built requirements no code cites, decisions no requirement cites and decisions with open actions. A superseded record moves to `docs/decision/superseded/` with `status: superseded` and `superseded_by:` (docs/decision/README.md).

Escalate with a decision record in this repository, never a loose question in a comment. Copy `docs/decision/TEMPLATE.md` to `docs/decision/<id>.md` (next free id in its area; look at the whole directory), add the row to the Open table of `docs/dev/OPEN-QUESTIONS.md`, and commit those two files on their own (`docs: raise <id>`, with `git add <the two files>`, not by stashing). Records live on master only: one raised on an agent's branch is cherry-picked to master before the owner is asked (owner, 2026-11-19). Keep working on something else while a question is open. A decision that makes dmzd differ from the goldens also gets a row in docs/dev/DEVIATIONS.md.

**A decision made.** Quote the owner's words verbatim in the record, move its row in `docs/dev/OPEN-QUESTIONS.md` to Decided, and add a row to `docs/dev/DEVIATIONS.md` if the output differs from the goldens.

## Bug reports

A defect goes in `bug_reports/report-NN.md` in this repository (next free number, format in `bug_reports/README.md`).

## Git

- Commit in small, reviewable steps. Messages say what and why. End them with the attribution line the session supplies, if it supplies one, and add no other trailer.
- Committing is allowed without asking. Pushing spends the owner's **push budget**, which is the standing approval: push whole milestones (a release, a fix the rig or field needs), not every commit, and say in the conversation which milestone a push covers. The count used is kept outside the repository (the assistant's `push-budget` note). Tags and releases need the owner. Nothing is pushed to the formula repository.
- CI runs on every push (`ci.yml`). Rig runs start only by dispatch and build dmzd from the **pushed** master commit.
- A run that only watches (dispatch, wait, fetch of a CI or rig log, a long job) is one background shell loop, `run_in_background` with `tests/rig/ci_run.py wait` ([docs/ci/RIG-ACCESS.md](docs/ci/RIG-ACCESS.md)); its completion notice is the signal. Do not poll by hand or spend a model on waiting.
- **Run logs last 14 days** (owner, 2026-12-24: "we have activated ARCHIVE jobs on forgejo. They will only last 14 days"). Forgejo deletes a run's job logs and artifacts 14 days after it ran, so a run number is evidence only while a copy exists. Every finished run that is waited on (CI, testing, release, rig) is fetched in the same background loop that waits for it, into the owner's private run archive outside this repository: `python3 tests/rig/ci_logs.py fetch N --out ../run_history/dmzd-runs` (`--artifacts` too for a release or a rig run whose artifacts are cited). A run cited in the spec, a decision, a bug report, a summary or a note is in that archive before the citation is committed; a run that is not there cannot be cited as evidence. The archive is private (field and rig detail stay out of this public repository), and its layout and the older archives are in [docs/ci/RIG-ACCESS.md](docs/ci/RIG-ACCESS.md).
- Rig dispatch is pre-authorized (owner, 2026-11-08) for every stage of [docs/ci/RIG-CAMPAIGN-2026-11.md](docs/ci/RIG-CAMPAIGN-2026-11.md). Before stage 4 (the hostb reboot) or stage 8 (the soak), say so in the conversation (stage, command, expected duration). Never dispatch beside a run that is still active in the same concurrency group.

## Working notes

- **Reading order** for a new session: this file; [docs/README.md](docs/README.md); [docs/spec/README.md](docs/spec/README.md) (the spec model); [docs/dev/AUDIT-2026-11-21.md](docs/dev/AUDIT-2026-11-21.md) (the milestones to the first field unit); [docs/dev/NEXT-RELEASE.md](docs/dev/NEXT-RELEASE.md) (what is open); [docs/dev/OPEN-QUESTIONS.md](docs/dev/OPEN-QUESTIONS.md); the newest file in [docs/dev/summaries/](docs/dev/summaries/README.md); [docs/ci/RIG-ACCESS.md](docs/ci/RIG-ACCESS.md) before a rig run.
- **Bring-up freeze: lifted** (owner, 2026-11-25: "72 hours is a watch period. M3 is done. We're moving on to next."). The freeze of 2026-11-21 ended with M3; the requests it collected are in the *Frozen requests* section of [docs/dev/NEXT-RELEASE.md](docs/dev/NEXT-RELEASE.md) and are now the next work, each through a decision record where it needs one. New requests still go into NEXT-RELEASE.md first.
- **The spec model.** Every area is a file in `docs/spec/`; interface contracts are in `docs/contracts/`; decision records are history. `tools/specgate.py` (in `make check`) fails when a cited id is undefined, a status is missing, a named test, decision or link does not exist, production code cites a `not built` or `planned` id, or a file that may not names `docs/old-docs`. Do not mark a requirement `built` without a named test, rig block or golden: an earlier draft overclaimed and the owner's review caught it.
- **Adding behaviour.** Update the spec requirement, its contract if an interface changed, and the tests (cite the id in a comment or test name); then `make check`. Alert ids go in [docs/admin/ALERT-CATALOGUE.md](docs/admin/ALERT-CATALOGUE.md) (a test checks it).
- **Not built.** The witness service is built (`internal/lease`, `internal/witness`, `dmzd-witness`; R-SW-29) and the guard does not use the lease yet, so the single-ip lease is not wired (docs/dev/WITNESS-PLAN.md); the Q-HA-4 standby default route is built for schema 2 (R-SW-35), without the internet-through-the-active-node scenario. [docs/spec/not-built.md](docs/spec/not-built.md) and the `not built` requirements say what else.
- **The local KVM bed first.** A change to takeover, rollback, provisioning, suppression or HA bring-up runs on [tests/vm/](tests/vm/README.md) (`python3 tests/vm/flow.py <scenario>`, no root, no rig) before any rig run: a bad takeover on a rig node loses it until someone is at its console.
- **The rigs.** Every rig host is dedicated to dmzd (owner, 2026-11-13): nothing else runs on them, so a node being quiet or rebooted is only ever dmzd's doing, and the only rule for using one is the concurrency-group rule (Git, above). rig-1 (vip-ha: hosta, hostb, cli1), rig-2 (single: hostc, cli2), cliw (the coordinator, shared by both), rig-sa (shared-ha: sa-a, sa-b, sa-cli, sa-isp, its own concurrency group), rig 1b (rig1b-hosta, rig1b-hostb: the takeover proof nodes); see [docs/ci/RIG-NETWORK.md](docs/ci/RIG-NETWORK.md). Evidence beyond the public job logs is in Loki (the repository is public, so detail stays there): `python3 tools/loki.py '{rig="dmz",host="hosta"} |~ "count check"' --since 30m`.
- **Tooling** in `tools/`: `specgate.py`, `loki.py`, `alloy-add.sh` (ships a rig node's journal to Loki), `forgejo-purge-runs.py` (dry run by default), `forgejo-run-index.py` (which archived log is which run), `gen-deps.py`, `ui-arch-dev.sh` (the web UI tools on Arch: headless chromium, node, the DevTools client; `--check` only checks); `tests/vm/` for the local bed, `tests/rig/ci_run.py` for dispatch and waiting.
- **Credentials** live in `credentials/` (mode 0600, git-ignored); never print a token or put one in a commit, a log or a bug report.
- **Gotcha.** A conntrackd flush on a standby whose management network is also its WAN side (rig-sa) can drop that node's own long-lived flows; the harness tolerates it and the product behaviour is as designed (R-HA-14).

## Versioning

- Versions are `major.minor.patch`. The version lives in `internal/version/version.go`, `packaging/arch/PKGBUILD` and `packaging/arch/witness/PKGBUILD` (`pkgver`, checked by TestWitnessPackage_RSW29_SeparateStaticAndNotEnabled); change all three in the same commit as the change that earns the bump.
- **Two lines** (owner, 2026-11-25: "You can branch 1.40.x off into it's own space for emergency fixes. For the time being, we should stay on the branch that can trigger CI."). `release-1.40` starts at 1.40.103 (`20121ad`, the field unit's build) and takes emergency fixes only, each bumping its last number (1.40.104, ...); a fix made there is also made on master. **master is the NEXT work, line 2.5 from 2026-12-16** (owner, 2026-11-25: "I think that we should pursue this as 2.0"; 2.0.0 to 2.0.66; owner, 2026-12-03: "Next version after 2.0.61 will be 2.1.0"; 2.1.0 to 2.1.100; owner, 2026-12-16: "we're goign to incremenet to 2.5.0 and resume from there"; 2.5.0 is the merge of `ui-dev`, then 2.5.1, ...), and stays the working branch: CI runs on pushes to master and the rig builds from the pushed master. Moving to 3.x is the owner's call.
