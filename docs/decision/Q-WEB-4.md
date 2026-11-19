---
id: Q-WEB-4
title: "How a secret reaches the unit: the dmzctl CLI by default, never a web form; --import-secrets as an opt-in"
status: decided
raised: 2026-11-19
decided: 2026-11-19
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

Owner (2026-11-19): "We clearly need a way to pass passwords/tokens to the unit.  This will apply equally from all sources and origins. I don't want to take crednetials from opnsense or pfsense, but perhaps in this case we should.  By default, these things should be managed from the dmzctl cli - but, perhaps I am being too rigid." and, after the three-part reading below was put to them: "yes, add the --import-secrets flag, that is a compromise."

1. One rule for every secret, from every source: the default way in is the `dmzctl` CLI (`dmzctl secret set` and `generate`, R-AI-4, which already exist). A secret never passes through the `dmzd-webbs` server or an HTTP form: option A is not taken.
2. The takeover (`dmzd-webbs install`) names the exact `dmzctl secret set` command for every secret file the converted config needs, and refuses to arm the HE update timer until the file exists (option B, pointing at the existing command). A console prompt (C) may call the same command later.
3. `dmzctl` import of an OPNsense or pfSense export gains an opt-in flag `--import-secrets`. Without it R-MIG-2 holds unchanged (no secret is copied). With it the values go straight to the 0600 files in their directories (R-SEC-41) and never into the YAML, the report, the activity log or the terminal.
4. Setting a secret from the API and Terraform is a separate question: Q-SEC-4.

## Actions

- [x] Spec: R-MIG-2 gains the `--import-secrets` exception (migrate.md), R-WEB-37 follows items 1 and 2 (webbs.md); tests: a value is in no output with and without the flag, the file is 0600 in its directory, `install` refuses to arm the timer without it.
- [x] (superseded wording) Spec change in webbs.md (new R-WEB id), a named test that the value is in no output, then the build.
