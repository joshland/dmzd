# The generated indexes

Two tab-separated files let a reader (a model above all) survey every decision and requirement without opening hundreds of long files. They are generated from
the human-readable sources, which stay as they are, and sit beside them:

| File | One line per | Columns |
|---|---|---|
| [decision/INDEX.tsv](../decision/INDEX.tsv) | decision record `Q-*` | id, area, status (open or decided, from the tables of [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md); `superseded` from the record), date, title, decision (at most 25 words), spec ids, related ids (Q-* and report-NN), cited_by (the requirements that cite it, `not-built` when [not-built.md](../spec/not-built.md) lists it, `project` for `kind: project`), open_actions (unticked `- [ ]` lines), superseded_by, issues (the record's `issues:`, `dmzd#6` form) |
| [spec/INDEX.tsv](../spec/INDEX.tsv) | requirement `R-<AREA>-n` | id, area, status exactly as the spec states it, title (first 12 words), decisions cited, named tests (the count, then the first three), evidence, code (the count, then every production file that cites the id) |

The decision column is the record's `Decision:` line (under its title; required by [TEMPLATE.md](../decision/TEMPLATE.md)); an older record without one falls back to the
outcome text of its table row. The evidence column says where the id appears: `rig` (tests/rig, docs/ci), `bed` (tests/vm), `golden` (internal/golden, reference/golden*),
`unit` (other Go and Python tests), `none`; classes combine with `+` (`rig+unit`). A named test counts for the class of the file that defines it. This is a citation
test, not a proof: a requirement a rig block covers without naming its id shows `unit` or `none`.

Commands:

- `make index` writes both files; commit them with the change that made them stale.
- `python3 tools/gen-index.py --check` is part of `make check` and fails with "run make index" when either file is out of date.
- `python3 tools/gen-index.py --gaps` lists the built requirements with neither `rig` nor `bed` evidence, by area, most first. It changes no status.
- `python3 tools/gen-index.py --audit` lists the built requirements that no production code cites, the decided records that nothing carries (README of
  docs/decision, step 6), and the decided records with open actions. It changes nothing.

The code column counts a file that ships or runs (Go outside `_test.go`, scripts, units, packaging; not tests, docs, goldens, `testdata/` or CI
definitions) and names the id in the `R-ABC-n` form (`// R-FW-6`). A requirement built only as rendered text still names the renderer function that
writes it. Superseded decision records are read from `docs/decision/superseded/` as well.

Never edit an INDEX.tsv by hand. The requirement parser is `requirements()` in [tools/specgate.py](../../tools/specgate.py); the output has no timestamp and runs in under a second.
