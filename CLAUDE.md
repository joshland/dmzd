# dmzd

OpenCode reads [AGENTS.md](AGENTS.md), not this file. Keep the two in step: a rule change lands in both in the same commit.

dmzd is the Go rebuild of the dmz firewall formula (an Ansible + Python formula for Arch Linux, in `../dmz-formula`). One daemon, `dmzd`, renders and applies a
firewall/router configuration; `dmzctl` is its CLI, `dmz-client` the VPN client helper, `dmz-witness` the optional HA lease witness. Licence: GPL-2.0-only.

**The formula is frozen** (owner, 2026-11-02). It was the bootstrap and basic concept-test framework, and it gave dmzd its baseline. Nothing is changed in
`../dmz-formula` any more: no fixes, no bug reports, no decision records, no commits, no pushes, no reference refreshes unless the owner asks. dmzd is the
only place where changes are made, and where dmzd's behaviour differs from the formula's, it does so by decision.

## Where the contract is

The formula's spec is the baseline for the behaviour dmzd keeps; where an area has moved to `docs/spec/`, that file is the spec and the formula's is history. Read it before writing code for an area:

| What | Where |
|---|---|
| The behaviour contract, with requirement ids `R-<AREA>-n` | `../dmz-formula/docs/spec/` (start with `README.md`: conventions, golden index, legacy map) |
| **dmzd's own spec**, area by area (what dmzd does now; migrated from the formula's spec one area at a time, the lease-names area first) | [docs/spec/](docs/spec/) (README: conventions), checked by `tools/specgate.py` in `make check` |
| **Communication contracts** (every interface between components or nodes: message, transport, authority, failure behaviour) | [docs/contracts/](docs/contracts/) |
| Owner decisions (`Q-<AREA>-n`) are history; a decision is done when the spec change it names is made | [docs/decision/](docs/decision/), [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md) |
| Architecture of dmzd (API, modules, HA, tiers, delivery plan) | `../dmz-formula/docs/PLATFORM-SPEC.md` |
| Alerting design | `../dmz-formula/docs/PLATFORM-ALERTING.md` |
| The implementation order for this repository | [docs/PLAN.md](docs/PLAN.md) |

**Parity was the first milestone** (Q-CORE-1), and it is no longer binding. dmzd started by reading today's `gateway.yml` (schema v1) and reproducing the
formula's rendered files, `plan.json`, error lists and apply semantics; the reference examples and goldens remain the baseline for the behaviour dmzd keeps. Where a
deliberate decision makes dmzd differ, **record the difference in [docs/DEVIATIONS.md](docs/DEVIATIONS.md) with the decision id and carry on**; do not stop for
parity, and do not treat a golden mismatch as a defect when a decision names the difference.

## The reference

`reference/` is a copy of the formula's test data at one formula commit (`reference/COMMIT`): `examples/`, `golden/` (rendered files and `plan.json` per example),
`golden_errors/` (`<case>.yml` in, `<case>.errors` out) and `gateway.schema.json`. It is not refreshed any more, since the formula is frozen; `make sync-reference`
stays for when the owner asks for it, and then the refresh is committed on its own with the new hash in the message.

- **The pinned reference is the baseline.** Make dmzd match it where dmzd keeps the behaviour. Do not edit files under `reference/`.
- **A bug in the reference is not fixed in the formula** (the formula is frozen). dmzd fixes it, and the record says "dmzd only" (Q-APPLY-9 is the first): the
  difference goes in [docs/DEVIATIONS.md](docs/DEVIATIONS.md) with the decision id. The formula's own tests and goldens are not changed.
- `tools/pyref.py` runs the formula's Python on any config (render or validate) in the golden layout. Use it to answer "what does the formula do for this input?"
  and for differential tests, instead of guessing from the Python source.

## Rules for code

- Go as in `go.mod`; the standard library first. A new dependency needs a reason in [docs/DEPS.md](docs/DEPS.md) (what, why, what the alternative was).
- Every Go file starts with `// SPDX-License-Identifier: GPL-2.0-only`.
- Cite requirement ids in comments and test names where the code implements one (`// R-FW-6`, `TestHold_RFW6_LanExcludesUnderlay`). Do not cite old "SPEC 9.x"
  numbers in Go; rendered text that contains them is golden content and stays byte-for-byte.
- Rendered output is produced from typed models, never by string-patching a previous output.
- Tests: table-driven; golden tests compare bytes and report the first differing line. `make check` (fmt, vet, staticcheck, tests with `-race`) passes before every
  commit.
- No behaviour without a requirement. If the spec is silent or ambiguous, run `tools/pyref.py`; if the formula's behaviour looks wrong, raise a decision record.

## Questions for the owner

Escalate with a decision record in this repository, never a loose question in a comment: copy `docs/decision/TEMPLATE.md` to `docs/decision/<id>.md` (next free id in its
area; look at the whole directory), add the row to the Open table of `docs/OPEN-QUESTIONS.md`, and commit those two files on their own (`docs: raise <id>`). The records
all live here (the formula's copies are history from before 2026-10-31; nothing new goes into `../dmz-formula/docs/decision/`). Keep working on something else while it is
open. A decision that makes dmzd differ from the reference also gets a row in docs/DEVIATIONS.md.

## Bug reports

A defect found in the baseline goes in `bug_reports/report-NN.md` in this repository only (next free number, format in `bug_reports/README.md`). Nothing is written
to `../dmz-formula/bug_reports/` any more: the formula is frozen, and the copies there are history.

## Git

- Commit in small, reviewable steps; one task of docs/PLAN.md per commit or several. Messages say what and why; end them with the attribution line the session gives.
- Committing is allowed without asking. Pushing needs the owner's approval; on 2026-10-27 the owner gave a **budget of 20 pushes** (the count used is kept in the memory note `push-budget`; spend them on whole milestones, not on every commit). Nothing is pushed to the formula repository. CI runs on every push to this repository (`ci.yml`).
- Every agent run that only watches (dispatch, wait, fetch of a CI or rig run, polling a long job) is handed to a Haiku subagent at low effort (`model: haiku`, `effort: low`) with the exact commands from docs/RIG-ACCESS.md; the lead reads its short report. Waiting on our own subagents needs no polling: their completion notifies the lead.
- The rig runners now belong to the organization and the rigs are shared with the Ansible formula. Rig dispatch is pre-authorized (owner, 2026-11-08) for every stage of docs/RIG-CAMPAIGN-2026-11.md, including stage 4 (the hostb reboot) and stage 8 (the soak). Tell the owner in the conversation, before dispatching, each time you start stage 4 or stage 8 (stage, command, expected duration). Never dispatch beside a run that is still active in the same concurrency group.

## Versioning

- Versions start at 1.0.0 (`major.minor.patch`).
- Significant changes bump the patch (1.0.0 → 1.0.1).
- Big features bump the minor (1.0.x → 1.1.0).
- Keep the version in one place and update it in the same commit as the change that earns the bump.
