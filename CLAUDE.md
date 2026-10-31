# dmzd

dmzd is the Go rebuild of the dmz firewall formula (an Ansible + Python formula for Arch Linux, in `../dmz-formula`). One daemon, `dmzd`, renders and applies a
firewall/router configuration; `dmzctl` is its CLI, `dmz-client` the VPN client helper, `dmz-witness` the optional HA lease witness. Licence: GPL-2.0-only.

## Where the contract is

Everything you build is specified in the formula repository. Read before writing code for an area:

| What | Where |
|---|---|
| The behaviour contract, with requirement ids `R-<AREA>-n` | `../dmz-formula/docs/spec/` (start with `README.md`: conventions, golden index, legacy map) |
| Owner decisions (`Q-<AREA>-n`), and the open-question index | [docs/decision/](docs/decision/), [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md) |
| Architecture of dmzd (API, modules, HA, tiers, delivery plan) | `../dmz-formula/docs/PLATFORM-SPEC.md` |
| Alerting design | `../dmz-formula/docs/PLATFORM-ALERTING.md` |
| The implementation order for this repository | [docs/PLAN.md](docs/PLAN.md) |

**The first milestone is parity** (Q-CORE-1): dmzd reads today's `gateway.yml` (schema v1), produces byte-identical rendered files and `plan.json` for every
reference example, the identical error list for every error case, applies with the formula's semantics, and passes the rig suite.

## The reference

`reference/` is a copy of the formula's test data at one formula commit (`reference/COMMIT`): `examples/`, `golden/` (rendered files and `plan.json` per example),
`golden_errors/` (`<case>.yml` in, `<case>.errors` out) and `gateway.schema.json`. Refresh it with `make sync-reference`, only when the formula's tree is clean,
and commit the refresh on its own with the new hash in the message.

- **The pinned reference is the truth.** Make dmzd match it. Do not edit files under `reference/`.
- **A bug in the reference is fixed in the formula first** (Q-PAR-1, Q-SCOPE-2), with its own test and golden change there; dmzd follows with a sync. Only a decision
  record that says "dmzd only" allows dmzd to differ, and then the difference goes in [docs/DEVIATIONS.md](docs/DEVIATIONS.md) with the decision id.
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

A defect found in the formula goes in `bug_reports/report-NN.md` (next free number, format in `bug_reports/README.md`), in this repository **and**
in `../dmz-formula/bug_reports/`, byte for byte. Keep the two directories identical (`diff -r bug_reports ../dmz-formula/bug_reports`).
Writing the formula's copy is the owner's instruction for this directory only; commit in the formula repository only when the owner says so.

## Git

- Commit in small, reviewable steps; one task of docs/PLAN.md per commit or several. Messages say what and why; end them with the attribution line the session gives.
- Committing is allowed without asking. Pushing needs the owner's approval; on 2026-10-27 the owner gave a **budget of 20 pushes** (the count used is kept in the memory note `push-budget`; spend them on whole milestones, not on every commit). A push to the formula repository that touches `tests/rig/**` starts `rig-inventory` on the nodes, so it still needs the owner's go like a dispatch. CI will be added later.
- Every agent run that only watches (dispatch, wait, fetch of a CI or rig run, polling a long job) is handed to a Haiku subagent at low effort (`model: haiku`, `effort: low`) with the exact commands from docs/RIG-ACCESS.md; the lead reads its short report. Waiting on our own subagents needs no polling: their completion notifies the lead.
- The rig runners now belong to the organization and the rigs are shared with the Ansible formula. Never dispatch a rig job or workflow without asking the owner first.

## Versioning

- Versions start at 1.0.0 (`major.minor.patch`).
- Significant changes bump the patch (1.0.0 → 1.0.1).
- Big features bump the minor (1.0.x → 1.1.0).
- Keep the version in one place and update it in the same commit as the change that earns the bump.
