# Decision records

The one place for dmzd's decisions (moved here from the formula repository on 2026-10-31; the formula's `docs/decision/` is the history before that and takes no new records).

Every question escalated to the owner gets one record here: `docs/decision/<id>.md` in this repository, made from [TEMPLATE.md](TEMPLATE.md). The record keeps the
question, the options, the recommendation, the owner's answer word for word, and what that answer means. The list of records, open and decided, is
[../OPEN-QUESTIONS.md](../dev/OPEN-QUESTIONS.md).

## How a question moves

1. **Raise.** Copy the template to `<id>.md` with `status: open`, fill in the question, the options and a recommendation, and add a line to the
   open list in OPEN-QUESTIONS.md.
2. **Explain.** When the owner asks for more, add the explanation to Context and set `status: needs-discussion`. The question stays in the open list.
3. **Decide.** Quote the answer verbatim under Decision with its date, say what it means, list the Actions, and set `status: decided` and `decided:`.
   Move the line from the open list to the Decided table in OPEN-QUESTIONS.md. A spec requirement that follows from it cites the id.
4. **Follow up.** Tick each action with its commit. A new question that an answer raises gets its own record (for example Q-FEAT-1 from Q-VAL-7).
5. **Change.** A decision is never edited away. A later decision gets a new record; the old one gets `status: superseded` and `superseded_by:`, a
   `> **Superseded** by ...` line under its title, its open actions marked void, and moves to [superseded/](superseded/) (its row moves to the Superseded table of
   OPEN-QUESTIONS.md, every link to it is updated). A decision only partly replaced stays here with a `> **Partly reversed** by ...` line. The first archive
   was the decision audit of 2026-12-05 ([../dev/DECISION-AUDIT-2026-12-05.md](../dev/DECISION-AUDIT-2026-12-05.md)).
6. **Carried.** A decided record is carried by the spec: a requirement cites its id, or `not-built.md` lists it as decided and not built, or its front matter
   says `kind: project` (a decision about the repository, the rig, packaging or releases that no requirement carries). `python3 tools/gen-index.py --audit`
   lists the decided records that are none of these.

## The index

[INDEX.tsv](INDEX.tsv) is generated (`make index`, [../dev/INDEXES.md](../dev/INDEXES.md)), one line per record, so a survey does not open 200 files. Every record carries
a one-line `Decision:` under its title (at most 25 words; "Not decided." while open). The index shows that line as the decision; a record without one (the older
ones) falls back to the outcome text of its row in OPEN-QUESTIONS.md. Never edit INDEX.tsv by hand; `make check` fails when it is stale.

## Ids

`Q-<AREA>-<n>`, numbered from 1 per area, never reused. Areas: CORE (the 2026-10-26 core questions), LEASE, MIG, SCOPE, REPO, RIG, PAR, CFG, VAL,
FW, SEC, NET, DHCP, V6, DNS, HA, APPLY, CLI, ALERT, FEAT (new features raised by an answer), PKG, FED (dmzd on Fedora, 2026-12-01). Add an area when none fits.

## Status

| Status | Meaning |
|---|---|
| `open` | waiting for the owner |
| `needs-discussion` | the owner asked for more; the explanation is in the record, waiting for the owner |
| `decided` | answered; the actions may still be open |
| `superseded` | replaced by a later record; the record is in [superseded/](superseded/) |

## Fields

Every record has the same front matter: `id`, `title`, `status`, `raised`, `decided`, `decider`, `blocks`, `spec`, `related`, `issues`, `superseded_by`, and optionally `kind`. `issues:` lists the issues on git.ashbyte.com the record answers or came from, as `<repository>#<number>` (`dmzd#6`, `dmzd-security#2`; [../dev/ISSUES.md](../dev/ISSUES.md)), so the link between a question and the people or agents who asked it survives (owner, 2026-12-20); empty when none. Entries of `spec:` name
the repository they point into: `formula:docs/spec/10-ha.md R-HA-9` (the formula's spec, which dmzd implements) or `dmzd:docs/dev/DEVIATIONS.md`. A decision that makes
dmzd differ from the pinned reference also gets a row in [../DEVIATIONS.md](../dev/DEVIATIONS.md) with the decision id.
