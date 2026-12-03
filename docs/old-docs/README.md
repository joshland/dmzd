# old-docs: the archive

**Isolated** (owner, 2026-11-22: "isolate old-docs except for deep reference requirements"). Nothing here describes what dmzd does now or plans
next, and nothing here is maintained: links inside may be broken and are not checked. The current documentation starts at
[../README.md](../README.md).

- **Do not read it for behaviour or plans.** Open a file here only when a task needs the history behind something (a decision record or a bug
  report cites it, or the owner asks), and treat what it says as what was true then.
- **Who may point here:** decision records and their index, bug reports, development summaries, the remediation triage of the archived review,
  and the files that describe this folder. A guide, the spec, a contract, code or a workflow never does: `tools/specgate.py` refuses it.
- Searches skip this folder by default (`.ignore` at the repository root); `rg --no-ignore-dot` includes it.
- A document moves here when it stops describing the current or the next state. If something here becomes current again, move it back and say
  why in the commit.

| What | Why it is here |
|---|---|
| [agent-rules-removed-2026-11-22.md](agent-rules-removed-2026-11-22.md) | rules removed or rewritten in CLAUDE.md, AGENTS.md and the assistant's memory on 2026-11-22, with the old text, for later consideration |
| [Q-RIG-3-evidence-2026-10.md](Q-RIG-3-evidence-2026-10.md) | the full text of decision record Q-RIG-3 when it was closed: rig phases V and W of 2026-10-28, with the captures and run tables |
| [CI-RUN-132.md](CI-RUN-132.md) | the report of one CI run (2026-11-06) |
| [STATUS-2026-11-10.md](STATUS-2026-11-10.md), [STATUS-2026-11-13.md](STATUS-2026-11-13.md) | snapshots of where the work stood; replaced by the plan, the summaries and the spec |
| [fable-spec/](fable-spec/) | the formula-era reference spec and its difference report; superseded by the spec (the formula is deprecated and not a reference) |
| [review/](review/) | the security review of 2026-11-09; its triage is `docs/dev/REMEDIATION_PLAN.md` |
| [design/](design/) | directions that are neither built nor planned: future IPsec, a dmzd replacement for keepalived, odd-signal detection |
| [webbs-action-plan-backup.md](webbs-action-plan-backup.md) | an older copy of `docs/dev/webbs-action-plan.md` |

The soak reports moved to `docs/ci/soak/` on 2026-11-22: they are current release evidence, and new ones are written there.
