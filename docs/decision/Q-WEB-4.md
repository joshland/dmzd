---
id: Q-WEB-4
title: "The HE update password: entered on the webbs page, or left to an explicit takeover step"
status: open
raised: 2026-11-19
decided:
decider: owner
blocks: [R-WEB-37]
spec: [spec/webbs.md, spec/ipv6.md, spec/security.md]
related: [Q-MIG-3, Q-WEB-2, Q-SEC-3]
superseded_by:
---

# Q-WEB-4: The HE update password: entered on the webbs page, or left to an explicit takeover step

## Question

The converted `gateway.yml` names `/etc/dmz/he/update.secret` (R-SEC-41) but the export's HE update password is stripped (R-MIG-2, R-WEB-16), so the file does not exist after the takeover and `dmzctl ipv6 tunnel update` (R-HE-6 step 5) fails. How does the password reach that file? Evidence: bug_reports/report-20.md point 3; R-WEB-37 ("owner decision pending").

## Context

R-WEB-16 says nothing leaves the browser; a password field would send a secret through the `dmzd-webbs` server process (R-WEB-33 places files on the device), and through the browser history of a local page. The page today points the admin at the path.

## Options

- A. A password field on the takeover page; `dmzd-webbs install` writes `/etc/dmz/he/update.secret` (0600, root) and never stores it in `gateway.yml`, the report, the activity log (R-WEB-41) or the browser. Cost: a secret passes through the webbs server.
- B. An explicit takeover step: `install` prints the command (`sudo install -m 0600 /dev/stdin /etc/dmz/he/update.secret`) and refuses to start the update timer until the file exists. Cost: a manual step, no secret in webbs.
- C. A in the console (terminal prompt without echo, R-WEB-39) rather than the web page. Cost: only when the admin has the console.

## Recommendation

C, falling back to B: the secret never crosses HTTP, and a terminal prompt is already owned by the console.

## Decision

Not decided.

## Actions

- [ ] Spec change in webbs.md (new R-WEB id), a named test that the value is in no output, then the build.
