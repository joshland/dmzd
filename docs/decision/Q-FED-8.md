---
id: Q-FED-8
title: "A confined SELinux domain, dmzd_t, for dmzd's own operations"
status: decided
raised: 2026-12-09
decided: 2026-12-09
decider: owner
blocks: []
spec: [docs/dev/FEDORA-PLAN.md]
related: [Q-FED-2, Q-FED-1]
kind:
superseded_by:
---

# Q-FED-8: A confined SELinux domain, dmzd_t, for dmzd's own operations

Decision: dmzd gets its own confined domain, dmzd_t, from AVC evidence; packages are installed by dmzctl, never the daemon; takeover stays in dmzctl.

## Question

Q-FED-2 made enforcing SELinux with a shipped policy the goal, and FEDORA-PLAN section 2.1 planned file contexts and booleans around an
unconfined dmzd (`unconfined_service_t`). Should dmzd run in a domain of its own instead?

## Context

rig-fed-1a ran the whole Fedora series under permissive mode on 2026-12-09 (runs 1437 to 1441, dmzd 2.1.67): every check passed except
report-117 (not SELinux). The binaries are installed with `install`, so dmzd runs unconfined and its own accesses are not audited; the
denials that matter today are those of the confined daemons it drives (Kea, bird, chronyd, dnsdist, keepalived). From 2.1.68 every
Fedora phase prints its AVCs in the job log (`FD.SELINUX.<phase>.avc`; a SKIP while permissive, a FAIL when enforcing).

## Decision

Owner (2026-12-09), verbatim: "We should add a step to print the AVCs into the job log or else the system logs.  We do want to make a dmzd_t to cover the operations of DMZ."

dmzd runs in `dmzd_t` (entry `dmzd_exec_t`), with file types for its own state, shipped as a policy module (`dmzd-selinux` subpackage), built
from AVC evidence in permissive mode on rig-fed-1a and the KVM bed, never from unreviewed `audit2allow -M` output. firewalld (`firewalld_t`)
is the nearest existing model: a confined daemon that writes nftables and talks to NetworkManager.

## Scope answers

Owner (2026-12-09), verbatim: "I don't know anything about real SELinux policies. 1. I don't know.  2. install through dmzctl or other explicit means.  3. agreed.  4. Agreed"

1. **Programs:** the owner leaves it to the evidence. Working plan, the proposal below: `dmzd` and its systemd-started helpers in `dmzd_t`, the witness in
   `dmzd_witness_t`, `dmzctl` in the admin's domain. It is revisited when the first policy has run on rig-fed-1a.
Owner (2026-12-09), verbatim, on answer 2: "It is suitable to move all package installations to the dmzctl, since apply is the correct space for altering system packages."

2. **Packages:** the daemon never installs a package. `dmzctl apply` installs what the plan needs in the admin's own session, then hands the
   apply to the daemon; an apply from the API, Terraform or webbs that needs a missing package is refused, naming the packages and the command
   (R-APPLY-64). On every family, not Fedora only: one behaviour.
3. **Takeover:** a `dmzctl` operation, outside `dmzd_t`.
4. **Distributions:** Fedora first, reference-policy form for RHEL/CentOS Stream.

**The CI runner** (owner, 2026-12-09, verbatim: "We also need to setup a selinux consideration for forgejo-runner, since it installs frmo source ,runs and root, andneeds to be abel to do all of the work on the system."):
forgejo-runner stays unconfined (`unconfined_service_t`, started by systemd); `FD.SELINUX.<phase>.runner` fails a run whose runner is
confined. A file the runner creates takes its directory's default type, not the module's (`install` to `/usr/bin/dmzd` gives `bin_t`, `mv`
keeps the old label), so every install step is followed by `restorecon` (`fed_stage.py` `selinux_module`, checked by `selinux.label` and
`selinux.domain`); without it the daemon would run unconfined and the series would prove nothing.

## The proposal the questions were asked on

1. **Which programs enter `dmzd_t`.** Proposal: the daemon `dmzd` and its helpers started by systemd (`dmz-ha-guard`, `dmz-vpn`,
   `dmzd-witness` in its own `dmzd_witness_t`); `dmzctl` stays in the admin's domain (it is the admin's tool and runs `sudo`).
2. **Package installs.** An apply through the daemon installs packages (R-APPLY-3). Allowing `dmzd_t` to run `dnf`/`rpm` means a
   transition to `rpm_t`, which is nearly unconfined. Alternative: the daemon refuses an apply that needs packages and `dmzctl` installs them
   in the admin's domain. Proposal: the transition first (behaviour unchanged), the split as a later question.
3. **The host takeover** (NetworkManager to networkd, `host takeover`) rewrites the host's network: proposal: it stays a `dmzctl` operation
   (admin domain), outside `dmzd_t`.
4. **Distributions.** Fedora first; the module is written in reference-policy form so that RHEL/CentOS Stream can take it (Q-FED-1).

## Actions

- [x] AVC report after every Fedora phase in the job log (tests/rig/fed_stage.py `selinux_report`, test `tests/test_fed_stage.py` SELinux).
- [x] Owner: the four scope questions (2026-12-09).
- [x] R-APPLY-64: the daemon installs no package; `dmzctl apply` installs first (2.1.68).
- [ ] Evidence: the Fedora series under permissive with the policy's file contexts in place, AVCs of `dmzd_t` collected.
- [ ] Spec: requirements for the domain, the file contexts and the zero-AVC rig line (`planned` until built); `dmzctl host check` SELinux row (FEDORA-PLAN 2.1 d).
- [ ] The module, the `dmzd-selinux` subpackage, `restorecon` in the rig install, then enforcing on rig-fed-1a.
