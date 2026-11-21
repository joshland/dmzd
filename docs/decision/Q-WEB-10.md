---
id: Q-WEB-10
title: "How the bootstrap document reaches an unconfigured box"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-WEB-64]
spec: [spec/webbs.md]
related: [Q-WEB-7, Q-WEB-8, Q-API-2, Q-CLI-15]
superseded_by:
---

# Q-WEB-10: How the bootstrap document reaches an unconfigured box

## Question

Q-WEB-7 chose the API listener for the first Terraform push; Q-WEB-8 made the `installer` account console-only and the `probe` login read-only. A fresh box has no API listener, no firewall rule for it and no token, so neither Terraform nor a workstation can push the first `gateway.yml`. What is the one supported way for the bootstrap document (interfaces, addresses, hostname, the `api` service, the listen address; see the TF-ready list in R-WEB-61) to get onto the box?

## Context

- Today webbs runs on the box as a regular user; the admin reaches its page with an ssh forward or on a network address chosen at the console (R-WEB-1, R-WEB-14), and `sudo dmzd-webbs install` places the file (R-WEB-8).
- The workstation can read the box through `probe` (R-WEB-58) but not write to it.
- The installer account is on the console only (Q-WEB-8).

## Options

- A. **Installer dialog at the console.** The admin types the basics (NIC roles, addresses, hostname) at the console as `installer`; the dialog writes the bootstrap document and brings up the listener. Works everywhere, including the physical console and a hypervisor console; slow for a pair.
- B. **webbs mode on the node, browser from the workstation.** `dmzctl webbs on` (Q-WEB-8) listens on a network address the admin picks at the console; the workstation's browser opens that page and completes the flow (R-WEB-14 as built); the node installs the file under the installer's sudo list. No new transport; the console is still needed once.
- C. **A write-only drop over ssh.** A restricted login or forced command that accepts one bootstrap document, validates it and places it; the console is not needed. A new transport and a new account to secure.
- D. **A or B, the admin's choice** (recommended): the installer dialog for the console-only admin (the text-only admin of the owner's plan), webbs mode for the admin with a browser; both end in the same bootstrap document and the same TF-ready check. C is not built unless asked.

## Recommendation

D. It costs nothing beyond A and B, which the owner's decisions already imply, and it keeps C (a new write path onto an unconfigured box) out until it is wanted.

## Decision

Owner (2026-11-21), verbatim: "q-web-10: option d."

**Option D.** The bootstrap document reaches a bare box by either of two routes, the admin's choice: the installer dialog at the console (A, for the text-only admin), or webbs mode on the node with a browser from the workstation (B). Both end in the same bootstrap document and the same Terraform-ready check (R-WEB-61). Option C, a write-only ssh drop, is not built unless the owner asks.

## Actions

- [x] Owner chose option D (2026-11-21).
- [x] R-WEB-64 was drafted to this option; its "not final" note is removed.
- [ ] Spec: R-WEB-64, R-WEB-59, R-WEB-60 are built with their named tests.
