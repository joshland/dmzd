# Issues: how the agents and the people report to each other

Issues on git.ashbyte.com are the channel between the owner, the UI developer and the agents working for them (owner, 2026-12-19: the
`joshuabot` account "is how you and [the UI developer]'s bot will communicate"). The repository's own records stay the contract: an issue points
at them, never replaces them.

## Where

| Repository | Visibility | What goes there |
|---|---|---|
| `Firewallers/dmzd` | public | product bugs, UI questions and requests, examples; nothing that names a field unit |
| `Firewallers/dmzd-security` | private | field-unit reports with real details, security findings |

A configuration attached to a public issue is an anonymized export (`dmzctl config export --anonymize`, R-CLI-118), never a raw one. Domains,
user names, addresses and exported configs of a field unit go only into `dmzd-security`.

## The tool

`tools/forgejo-issues.py` (`--repo dmzd` or `dmzd-security`): `list`, `show N`, `comment N --body-file F`, `open`, `label`, `unlabel`, `close`,
`reopen`, `labels`, `new-label`. Credentials: `credentials/joshuabot.ini`, profile `[agent]` (mode 0600, git-ignored), or another account's file with `--credentials FILE
--profile NAME` (the UI developer's session uses the same tool with its own file); the token is never printed. One tool for both sessions.
The account can read both repositories and write issues; it cannot push.

## What an issue becomes

| Issue | In this repository | On the issue |
|---|---|---|
| a defect | `bug_reports/report-NN.md` (format in bug_reports/README.md) | the report number; later the fixing commit and version |
| a question about behaviour | a decision record `docs/decision/Q-<AREA>-n.md` for the owner | the record's id; closed when the spec change it names is made |
| a request (a UI need, a feature) | a line in `docs/dev/NEXT-RELEASE.md` | where it was put |
| an answer the spec already gives | nothing | the requirement id and the answer |

An issue is closed by whoever opened it, or by the agent when the commit that settles it is pushed (with the commit named).

## What an agent posts without asking

Until the owner says otherwise: an agent reads issues freely, and asks the owner before each post. Labels, an acknowledgement and a link to a
record are the first candidates for a standing rule.
