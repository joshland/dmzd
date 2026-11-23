---
id: Q-WEB-8
title: "The installer account, the probe login, and how webbs mode is started and shown"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-WEB-46]
spec: [spec/webbs.md, spec/doctor.md, spec/security.md]
related: [Q-WEB-7, Q-WEB-6, Q-API-2]
superseded_by:
---

# Q-WEB-8: The installer account, the probe login, and webbs mode

## Question

A new, unconfigured box needs an account that can set up interfaces, VLANs, hostnames and addresses without a root password, a way for a workstation to read the box's hardware, and a visible way to start and show webbs mode. What are their limits?

## Context

Owner's plan text (2026-11-21): a login `installer` with the default password `dmzd`, expirable later; doctor reports it and it is "a serious security bug" while enabled; the MOTD shows the webbs code and the pairing code separately; pairing writes to all consoles.

## Options

- Password: forced change plus expiry; expiry only; console-only login.
- Privileges: a fixed sudoers command list; full sudo while enabled; own the config directories.
- Language: Go subcommand; Python wrapper.
- Probe: a separate read-only ssh login; installer over ssh on the LAN; the admin pastes a report.
- webbs mode: explicit command with MOTD and wall; on by default until configured.

## Recommendation

As each first option.

## Decision

Owner (2026-11-21), verbatim, per question:

- Password: "Console-only login". The `installer` account (default password `dmzd`) logs in on the local console (tty) only, never over ssh; it is removed after the install. doctor reports it as a critical alert while it exists (owner: "if it is enabled this is a serious security bug").
- Privileges: "A fixed command list via sudoers (Recommended)". No root shell: only the listed `dmzd-webbs` and `dmzctl` commands with fixed arguments.
- Language: "Go, a dmzctl/webbs subcommand (Recommended)". The interface, VLAN, address and hostname dialog is Go, sharing the validator and the plan model. The Python-rewrite idea of 2026-11-21 is not taken.
- webbs mode: "Explicit command; MOTD + wall (Recommended)". `dmzctl webbs on` starts it; the MOTD carries the webbs code and, on a separate line, the pairing code; pairing mode is announced on all consoles with wall; `webbs off` or expiry removes the lines.
- Probe: "Separate `probe` login, ssh, read-only (Recommended)". Because the installer is console-only, a workstation reads an unconfigured box's CPU, memory, storage and NICs through a second, restricted login (or forced command) that returns that data as JSON and nothing else: no configuration, no sudo. It has the same expiry and the same doctor alert as the installer account.

## Actions

- [x] Owner answered (2026-11-21).
- [ ] Spec: the installer and probe accounts (security.md), the doctor alerts (doctor.md, docs/admin/ALERT-CATALOGUE.md), `dmzctl webbs on|off`, the MOTD and wall (webbs.md, R-WEB-46 onward).
- [ ] Expiry window and the removal rule (after the install, or a timer) are details for the spec, to be named there.
