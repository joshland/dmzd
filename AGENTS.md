# dmzd

dmzd is the Go rebuild of the dmz firewall formula (Ansible + Python, Arch Linux, in `../dmz-formula`). One daemon, `dmzd`, renders and applies a firewall/router configuration; `dmzctl` is its CLI, `dmz-client` the VPN client helper, `dmz-witness` the optional HA lease witness. Licence: GPL-2.0-only.

This file is the OpenCode copy of [CLAUDE.md](CLAUDE.md). OpenCode loads `AGENTS.md` only. When a rule here changes, change `CLAUDE.md` in the same commit, and the other way around.

Current version is `internal/version/version.go` (`Version`). Where the work stands is [docs/PLAN.md](docs/PLAN.md); the post-parity order is the "Direction change (owner, 2026-10-30)" section, with detail in [docs/design/overlay-api-v2.md](docs/design/overlay-api-v2.md).

**The formula is frozen** (owner, 2026-11-02). It was the bootstrap and basic concept-test framework, and it gave dmzd its baseline. Nothing is changed in `../dmz-formula` any more: no fixes, no bug reports, no decision records, no commits, no pushes, no reference refreshes unless the owner asks. dmzd is the only place where changes are made, and where dmzd's behaviour differs from the formula's, it does so by decision.

## Where the contract is

The formula's spec is the baseline for the behaviour dmzd keeps; where an area has moved to `docs/spec/`, that file is the spec and the formula's is history. Read it before writing code for an area.

| What | Where |
|---|---|
| Behaviour contract, requirement ids `R-<AREA>-n` | `../dmz-formula/docs/spec/` (start with `README.md`) |
| **dmzd's own spec**, area by area (migrated from the formula's spec one area at a time) | [docs/spec/](docs/spec/) (README: conventions), checked by `tools/specgate.py` in `make check` |
| **Communication contracts** (every interface between components or nodes: message, transport, authority, failure behaviour) | [docs/contracts/](docs/contracts/) |
| Owner decisions (`Q-<AREA>-n`) are history; a decision is done when the spec change it names is made | [docs/decision/](docs/decision/), [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md) |
| Architecture (API, modules, HA, tiers, delivery) | `../dmz-formula/docs/PLATFORM-SPEC.md` |
| Alerting design | `../dmz-formula/docs/PLATFORM-ALERTING.md` |
| Implementation order for this repository | [docs/PLAN.md](docs/PLAN.md) |

The first milestone was parity (Q-CORE-1): schema v1 `gateway.yml`, byte-identical rendered files and `plan.json`, the same error list, the formula's apply semantics, the rig suite. Since 2026-10-30 the owner said **fix forward**: dmzd moves on its own. Parity is no longer binding where a deliberate decision differs: record the difference in [docs/DEVIATIONS.md](docs/DEVIATIONS.md) with the decision id and carry on, do not stop for parity. Do not migrate existing configs (schema v2 has no v1 migration).

## The reference

`reference/` is a copy of the formula's test data at one formula commit (`reference/COMMIT`): `examples/`, `golden/`, `golden_errors/` and `gateway.schema.json`. It is not refreshed any more, since the formula is frozen; `make sync-reference` stays for when the owner asks for it, and then the refresh is committed on its own with the new hash in the message.

- **The pinned reference is the baseline.** Make dmzd match it where dmzd keeps the behaviour. Do not edit files under `reference/`.
- **A bug in the reference is not fixed in the formula** (the formula is frozen). dmzd fixes it, and the record says "dmzd only" (Q-APPLY-9 is the first): the difference goes in docs/DEVIATIONS.md with the decision id. The formula's own tests and goldens are not changed.
- `tools/pyref.py` runs the formula's Python on any config (render or validate) in the golden layout. Use it to answer "what does the formula do for this input?" instead of guessing from the Python source.

## Rules for code

- Go as in `go.mod`; the standard library first. A new dependency needs a reason in [docs/DEPS.md](docs/DEPS.md) (what, why, what the alternative was).
- Every Go file starts with `// SPDX-License-Identifier: GPL-2.0-only`.
- Cite requirement ids in comments and test names where the code implements one (`// R-FW-6`, `TestHold_RFW6_LanExcludesUnderlay`). Do not cite old "SPEC 9.x" numbers in Go; rendered text that contains them is golden content and stays byte-for-byte.
- Rendered output comes from typed models, never by string-patching a previous output.
- Tests are table-driven. Golden tests compare bytes and report the first differing line. `make check` (gofmt, vet, staticcheck, tests with `-race`) passes before every commit.
- No behaviour without a requirement. If the spec is silent or ambiguous, run `tools/pyref.py`. If the formula's behaviour looks wrong, raise a decision record.

## Questions for the owner

Escalate with a decision record in this repository, never a loose question in a comment. Copy `docs/decision/TEMPLATE.md` to `docs/decision/<id>.md` (next free id in its area; look at the whole directory), add the row to the Open table of `docs/OPEN-QUESTIONS.md`, and commit those two files on their own (`docs: raise <id>`). New records live here only. The formula's `docs/decision/` copies are history from before 2026-10-31; do not add records there. Keep working on something else while a question is open. A decision that makes dmzd differ from the reference also gets a row in docs/DEVIATIONS.md.

## Bug reports

A defect found in the baseline goes in `bug_reports/report-NN.md` in this repository only (next free number, format in `bug_reports/README.md`). Nothing is written to `../dmz-formula/bug_reports/` any more: the formula is frozen, and the copies there are history.

## Git

- Commit in small steps, one task of docs/PLAN.md per commit or several. Messages say what and why. Do not add a Claude `Co-Authored-By` trailer. If the session itself supplies an attribution line, end the message with that line.
- Committing is allowed without asking. Pushing needs the owner's approval. On 2026-10-27 the owner gave a budget of 20 pushes; spend them on whole milestones, not on every commit. The count lives in the owner's notes (`push-budget`), not in this repo: ask before spending one, and say which milestone it covers.
- Nothing is pushed to the formula repository. CI runs on every push to this repository (`ci.yml`).
- The rig runners belong to the organization and are shared with the Ansible formula. Rig dispatch is pre-authorized (owner, 2026-11-08) for every stage of docs/RIG-CAMPAIGN-2026-11.md, including stage 4 (the hostb reboot) and stage 8 (the soak). Tell the owner in the conversation, before dispatching, each time you start stage 4 or stage 8 (stage, command, expected duration). Never dispatch beside a run that is still active in the same concurrency group.
- A run that only watches (wait, fetch a CI or rig log, poll a long job) goes to a subagent, with the exact commands from [docs/RIG-ACCESS.md](docs/RIG-ACCESS.md). Read its short report. Do not poll a subagent: its completion is the signal. Do not pick a model for that subagent unless the owner names one.

## Versioning

- Versions are `major.minor.patch`, starting at 1.0.0. The single source is `internal/version/version.go`.
- A significant change bumps the patch (1.0.0 to 1.0.1). A big feature bumps the minor (1.0.x to 1.1.0).
- Update the version in the same commit as the change that earns the bump.
