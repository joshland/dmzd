---
id: Q-CLI-18
title: "Bring-up order: a fast initial takeover first, then bootstrap provisioning (webbs, probe, ssh, Terraform token)"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [M2, M3 of docs/AUDIT-2026-11-21.md]
spec: [docs/spec/cli.md, docs/spec/webbs.md, docs/spec/security.md]
related: [Q-CLI-16, Q-WEB-8, Q-WEB-9, Q-WEB-10, Q-LOG-3]
superseded_by:
---

# Q-CLI-18: Takeover first, then bootstrap provisioning

## Question

The bring-up order is `dmzctl setup` → `host check` → `validate` → `host takeover`: the admin must write a whole configuration on a box that is not yet under
dmzd, with the box's own network manager still running, before anything is proven. Every field attempt failed in that order (report-35 to report-40), and
`dmzd` itself starts only at the end (or never: nothing enables `dmzd.service`), so a later `dmzctl apply` runs with or without a rollback timer depending on
whether the daemon happens to run. What order should a box come up in?

## Options

- A: keep the order; fix the defects one by one (today).
- B: a fast initial takeover first, with a minimal configuration (names and the addresses that matter), which starts dmzd and a provisioning mode; the full
  configuration is then made in webbs (or by Terraform) and applied through the daemon (recommended).

## Decision

Owner (2026-11-21), verbatim: "the setup is very awkward as well, we have various routes. cli-based setup is supposed to have a user that runs a dedicated installer, but it doesn't get created. The standalone is close to working, but the initial setup and takeover is really awkward. Until we have full images that we publish, this will likely be the case. A modification of archinstall with custom network extentions is a NEXT-NEXT-NEXT problem, but the bootstrap provisioning may be the first logical step. 1. approve keys, 2. install dmzd, 3. run a fast initial takeover that automatically starts dmzd-webbs. Since most of the functions of dmzd-webbs is browser activated, then we really just need a way to retrieve the local keys from the cli. but, the current [ctl] setup; [ctl] host check; [ctl] validate; [ctl] takeover seems out of order. Perhaps the right flow is [ctl] takeover -> name and number relevant addresses; then we have bootstrap provisioning ready. It can run sshd, the node check endpoint, webbs, and allow a tf token setup to be generated if that is the path chosen. [...] It's possible that changing the bootstrapping will allow dmzd to run earliery and solve most of the issues."

Answers to the four details (2026-11-21, chosen in the session): auto-confirm — "Auto-confirm if verified (Recommended)"; webbs listen — "Management address + login code (Recommended)"; installer account — "Keep it, create it automatically"; command — "dmzctl takeover (Recommended)".

What it means:

1. The flow is: approve the package keys → install (`dmzd-all`, Q-PKG-8) → `dmzctl takeover` at the console.
2. `dmzctl takeover` runs the preflight of `host check` (FIX rows refuse). It names the NICs by MAC (`wan0`, `lan0`) and numbers what matters: the WAN keeps
   its current address and gateway (or DHCP), and one management address goes on the LAN NIC (prompted at the console, or given by flags). It writes a
   minimal, validated `gateway.yml` with ssh and the provisioning ports reachable from the management LAN and no DHCP/DNS services yet. It then takes over under
   the dead-man timer (suppression of Q-CLI-16, `--rename-links`).
3. When the box verifies (addresses up, default route, gateway answers, sshd listens), the takeover **confirms itself**; any failed check rolls back as
   today. `--no-auto-confirm` keeps the second-session confirm.
4. After the confirm, `dmzd.service` is enabled and running: from then on every apply goes through the daemon (rollback timer and confirm), one mode only.
5. **Provisioning mode** starts: sshd, the node-check endpoint (the probe login, R-WEB-58), and `dmzd-webbs` on the management address behind a one-time
   login code, for a window (default 24 h) or until the first confirmed full configuration. Terraform is offered, not started: one command generates the
   token and the bootstrap document.
6. `dmzctl provision status` prints, at the CLI, what the browser needs: the webbs URL, the login and pairing codes, the ssh host key fingerprint and the API
   certificate pin. The console message shows the same.
7. The `installer` account is kept and created automatically (password `dmzd`, console only, expiring, removed at the confirm of the full configuration, as
   R-SEC-44 says; the doctor warns while it exists).
8. The setup-first order (`setup` before the takeover) stops being the documented path; FIELD-RUNBOOK.md is rewritten to this order.

The bring-up freeze (CLAUDE.md) still holds for anything outside this decision.

## Actions

- [ ] spec: new requirements in cli.md (the fast takeover, auto-confirm, dmzd enabled), webbs.md (provisioning mode, listen, login code), security.md (installer created automatically)
- [ ] build, test first; rig proof on rig 1b (audit section 9)
- [ ] FIELD-RUNBOOK.md rewritten to the new order
