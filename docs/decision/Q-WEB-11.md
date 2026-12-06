---
id: Q-WEB-11
title: "May webbs apply and confirm a configuration in provisioning mode, from the browser?"
status: decided
raised: 2026-11-22
decided:
decider: owner
blocks: [the browser-only bring-up of Q-CLI-18]
spec: [docs/spec/webbs.md, docs/spec/security.md, docs/spec/api.md]
related: [Q-CLI-18, Q-WEB-4, Q-WEB-8]
superseded_by:
---

# Q-WEB-11: webbs applies in provisioning mode

## Question

Q-CLI-18 says "most of the functions of dmzd-webbs is browser activated". After `dmzctl takeover`, the admin builds the configuration in webbs, but the
page can only **save** a draft: installing it and applying it are sudo steps at the console (`dmzd-webbs install FILE --replace`, `dmzctl apply`,
`dmzctl confirm`; FIELD-RUNBOOK step 5). webbs runs without privilege by design (R-WEB-3, it never writes `/etc`), and the daemon's API socket is
root-only. Should webbs be able to apply and confirm while provisioning is on?

## Options

- **A: no (today).** The page ends with the three console commands. Safe and simple; the admin needs a shell on the box at the end.
- **B: a provisioning-scoped apply path (recommended).** `dmzctl provision start` mints an apply-scope API token that expires with the provisioning window
  and hands it to the webbs unit only (a systemd credential, never in the browser). The daemon listens on 127.0.0.1:8443 while provisioning is on. The
  review page gets "Apply" (the daemon validates, renders, applies under its rollback timer; the page shows the deadline) and "Confirm"; secrets are still
  never typed in the page (Q-WEB-4). `provision off` and the expiry revoke the token. Cost: webbs gains the power to change the box during the window, gated by
  the login code and the management network only.
- **C: webbs runs as root.** Rejected: it breaks R-WEB-3 and widens every webbs defect to root.

## Recommendation

B: it keeps webbs unprivileged (it holds a token, not root), the daemon remains the only writer with its rollback and confirm, and the power ends with the
provisioning window.

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-web-11: option b"

Option B: a provisioning-scoped apply path (token for the webbs unit only, expires with the provisioning window).

## Actions

- [x] spec: R-WEB-73 (R-WEB-66 had gone to Q-MIG-5) and R-SEC-48 for the token (2026-12-06)
- [x] built with tests, 2.1.34 (2026-12-06): the token in its own file, the credential, the 127.0.0.1:8443 listener, the page's Apply, Confirm, Roll back
- [x] rig proof in rig-1b provisioning (run 1332 on 2.1.35, P1.RSEC48: listener, files, credential, wrong token, apply, confirm, closed after off; all pass)
