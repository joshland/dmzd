# Agent rules removed or rewritten, 2026-11-22

The owner asked (2026-11-22): "review CLAUDE, AGENTS and MEMORY. We should clean up useless/contradictory or malefactory things in there. Log
the removes to docs/old-docs for future consideration." This is that log: each entry has the old text, what replaced it, and why. Nothing here is
a rule any more. If one should come back, put it back in CLAUDE.md and AGENTS.md together (a test keeps them identical apart from line 3).

## CLAUDE.md and AGENTS.md

The two files had drifted: AGENTS.md was a reworded copy with rules of its own. They are now one text that differs only in line 3
(`tests/test_agent_files.py`).

| # | Old text (where) | Now | Why |
|---|---|---|---|
| A1 | "Do not add a Claude `Co-Authored-By` trailer. If the session itself supplies an attribution line, end the message with that line." (AGENTS) against "end them with the attribution line the session gives" (CLAUDE) | "End them with the attribution line the session supplies, if it supplies one, and add no other trailer." | contradictory: the two files gave opposite first instructions |
| A2 | "The count used lives in the owner's notes (`push-budget`), not in this repo: ask before spending one, and say which milestone it covers." (AGENTS) | the budget is the standing approval; say which milestone a push covers; tags and releases need the owner | contradicted CLAUDE.md and the owner's grant ("this project works on push budgets - you have 40", 2026-11-21; "you have permissions to push", 2026-11-19) |
| A3 | "Where the work stands is docs/dev/PLAN.md; the order is the "Direction change (owner, 2026-10-30)" section, with detail in docs/dev/design/overlay-api-v2.md." (AGENTS) | removed; the reading order names the audit and NEXT-RELEASE | stale: the order since 2026-11-21 is the audit's milestones and the bring-up freeze |
| A4 | Reading order: "... docs/dev/REMEDIATION_PLAN.md, docs/ci/RIG-CAMPAIGN-2026-11.md, ..." | docs/README.md, the audit, NEXT-RELEASE, OPEN-QUESTIONS, the newest summary, RIG-ACCESS | the remediation plan is the triage of the 2026-11-09 review, the campaign was written for dmzd 1.24.0; both stay in docs/ and are reachable from docs/README.md, but a new session should not start there |
| A5 | "Haiku watchers did not wait reliably." and the `chain.sh` pointer to TEST-STREAMLINING-NOTES (CLAUDE) | one background shell loop, its completion notice is the signal | the memory note said "Haiku at low effort" was allowed, CLAUDE.md said it did not work; the loop is the one rule (the owner's words are kept below, M3) |
| A6 | "the only rule for using one is the concurrency-group rule below" | "(Git, above)" | the rule is in the Git section, above the note |
| A7 | Versioning: "Versions start at 1.0.0", "Keep the version in one place" (CLAUDE); "The single source is internal/version/version.go" (AGENTS) | version.go and PKGBUILD `pkgver` in the same commit; the current line is 1.40 | wrong: the version lives in two files; the 1.40 rule was only in the memory |
| A8 | Tooling: "`spec_migrate.py`" | removed from the list (the file stays) | it copies areas from the deprecated formula's spec; the migration is finished and the formula is not a reference |
| A9 | "The implementation order for this repository: docs/dev/PLAN.md" (table row) | "Every other document, by guide and priority: docs/README.md" | PLAN.md is one of many dev documents; the index lists it |
| A10 | "`docs/old-docs/` holds history ... It is not a reference: do not read it for behaviour" | "The archive is isolated": only decision records, bug reports and summaries may cite it; the spec gate refuses other references; searches skip it (`.ignore`) | the owner: "isolate old-docs except for deep reference requirements" |
| A11 | "samples/ and bug_reports/dmzd-*.yml are git-ignored" (stated in the session, not enforced) | `bug_reports/dmzd-*.yml` added to `.gitignore` | it was not ignored: two field configs sat untracked in bug_reports/ and one `git add -A` away from a public commit |

Added (not removals): the public-repository rule for field unit details; decision records raised on agent branches are cherry-picked to master
(was memory only); the local KVM bed comes before any rig takeover run (was memory only); rig 1b in the rig list.

## The assistant's memory (outside the repository)

| # | Note | Old content (summary or quote) | Done | Why |
|---|---|---|---|---|
| M1 | `rig-hosts-dedicated` | "Every rig host ... is dedicated to dmzd; nothing else uses them" (owner, 2026-11-13) | deleted | the same rule is in CLAUDE.md, "The rigs" |
| M2 | `bringup-freeze` | the freeze until M3, the exceptions; why: "the schedule slipped because work went into new ways in (about 9 entry points) instead of finishing one; adoption is 0" | deleted | the rule is in CLAUDE.md; the reason is kept here |
| M3 | `monitoring-token-cost` | owner, 2026-11-18: "For monitoring, we should either use haiku low or else background loops. I don't like burning tokens on this." | deleted | CLAUDE.md has the loop rule; it contradicted CLAUDE.md on Haiku (A5) |
| M4 | `decisions-on-master` | owner, 2026-11-19: "let's keep all of the questions and decision records in the main repo. It's too complicated otherwise." | deleted | moved into CLAUDE.md, "Questions for the owner" |
| M5 | `version-1-40-dot-releases` | owner, 2026-11-16: "we're working on 1.40, version changes should be tracked while keeping the major and minor the same but increasing the dot release." | deleted | moved into CLAUDE.md, "Versioning" |
| M6 | `git-identity` | identity set in git config 2026-11-10 (before that, sessions passed the author by environment variables); reference/golden edits and the PKGBUILD bump allowed | deleted | the permissions are in CLAUDE.md; the rest was history (the e-mail address in it is not copied here: the repository is public) |
| M7 | `push-while-testing` | owner, 2026-11-19: "until we have stable evidence from tests, you have permissions to push. please keep testing and continue operating. We want to drive to completion." | folded into `push-budget` | two notes on one permission; the budget of 2026-11-21 is the current grant |
| M8 | `nonlocal-bind-and-kea-decisions` | keep `ip_nonlocal_bind`; Kea duplicates are a Kea issue "(decision record not yet written)"; "pfSense examples: owner will supply shortly" | deleted | all three are done and recorded: Q-DHCP-3 (nonlocal bind, report-17), Q-MIG-3 / R-MIG-11 (the pfSense fixture is in internal/migrate/opnsense/testdata) |
| M9 | `field-plan` | "Pair 1, first field test: shared-ha ... Pair 2: VIP-HA ...", with "Superseded in part (owner, 2026-11-21): the FIRST field unit is a single standalone box" on top | rewritten | contradicted itself; the owner's plan of 2026-11-22 replaces it: x762 standalone (BGP, DHCP relay, lease names), cutover from OPNsense, then x762 to shared-ha; a second unit VIP-HA from the start, one subnet growing, nested BGP |
| M10 | `local-kvm-bed` | "`python3 tests/vm/flow.py` = V1-V4, about 15 min, 36 checks" | rewritten | stale (V1 to V14 now); the rule moved to CLAUDE.md, the note keeps the machine facts |
