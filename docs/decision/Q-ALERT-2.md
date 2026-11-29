---
id: Q-ALERT-2
title: "A boot-health check on every dmzd node: read the finished boot, raise alerts on known stalls and degradations, and say what to do"
status: decided
raised: 2026-11-28
decided: 2026-11-28
decider: owner
blocks: []
spec: [docs/spec/alerts.md, docs/spec/doctor.md, docs/admin/ALERT-CATALOGUE.md, docs/spec/api.md]
related: [Q-ALERT-1, Q-LOG-4, Q-NET-7]
superseded_by:
---

# Q-ALERT-2: A boot-health check on every dmzd node

## Question

Should dmzd check every boot after it finishes, raise alerts on known stalls and degradations, and give recommendations? If so, what does it check,
which alerts, and where does it run? Owner (2026-11-28), verbatim: "Maybe a utility script that starts after full boot on dmzd live hosts looking at
host boot results and making recommednations.  It could pop alerts on known issues or degradations?"

## Context

- Rig phase Z already reads a node's boot from systemd's own journal records (`tests/rig/sysdscan.py`). That covers failed units, start and stop
  timeouts, network-online measured from networkd's start, the time before networkd, unclean-shutdown signs and VRRP's last words. It runs only on the
  rig, during a test.
- Run 974 (rig SA, 2.0.26): sa-b was online 1.3 s after networkd started, but networkd started 33.4 s into userspace. Most of that was a 10 s stall
  of the whole guest: journald took 5.4 s to flush 1301 entries, and the kernel logged `clocksource: Watchdog remote CPU 1 read timed out`. The other
  costs were `ldconfig` after a package change (8 s) and `systemd-nsresourced` (3 s). The same boot showed two housekeeping findings: `/boot` (FAT)
  "not properly unmounted", and a world-readable boot loader random seed. In the field, nothing would have told the operator about any of these.
- dmzd already has an alert engine (R-ALERT-1 to 8), `dmzctl doctor`, `/metrics` and the catalogue. A boot check fits there; it needs no new tool.

## Options

- A. Nothing in the product; the rig's scan stays a test tool.
- B. A separate script or unit (`dmz-boothealth.service`, after `multi-user.target`) that writes a report. It is simple, but the result lives
  outside the alert engine, the API and doctor, so it is one more place to look.
- C. **dmzd's daemon runs the check once per boot, after the boot has finished, and feeds the result to the alert engine, doctor and `/metrics`.**
  The rig's phase Z then checks dmzd's own verdict as well as its scan.

## Recommendation

C, in steps.

1. **When.** Once per boot: when `systemctl is-system-running` is no longer `starting` (or 5 minutes after the daemon starts, whichever comes
   first), plus 30 s for late units. The result is kept for that boot and served from memory. It is cheap: one bounded journal read of the current
   boot.
2. **What it reads.** The current boot's systemd records (the same MESSAGE_IDs sysdscan reads), the kernel's lines, journald's flush line,
   `systemd-detect-virt` (so a recommendation says "the hypervisor host" or "the disk" as fits), and the previous boot's shutdown when the journal has
   it. The parser moves from the rig's Python into Go (`internal/boothealth`) with the rig's tests ported, and phase Z keeps its scan as a
   cross-check.
3. **The findings and their alerts** (proposed ids; class *problem* unless noted, held until the next boot or an acknowledgement):

   | Id | Condition | Severity | What the alert says to do |
   |---|---|---|---|
   | AL-BOOT-1 | network-online more than 15 s after networkd started (R-SW-45 cap + 5 s) | warning | dmzd's own path: `dmzctl doctor`, the links not configured, wait-online |
   | AL-BOOT-2 | the kernel saw the machine stall: clocksource watchdog timeout, RCU stall, soft lockup, hung task | warning | under a hypervisor: host CPU or storage contention (the host checklist in the install guide); on metal: firmware, power, the disk |
   | AL-BOOT-3 | slow storage: journald's flush rate under a threshold (proposed: more than 1 s per 1000 entries), or a mount or fsck over 5 s | warning | the VM disk's cache, IO thread and backing store, or the disk's health (SMART) on metal |
   | AL-BOOT-4 | a unit of the dmzd stack failed or timed out during startup | critical | that unit's journal, `dmzctl doctor` |
   | AL-BOOT-5 | the previous shutdown was unclean: journald files renamed, a filesystem recovered, `FAT-fs ... not properly unmounted`, a VRRP master that stopped without priority 0 | warning | power and shutdown path; the HA peer's takeover time |
   | AL-BOOT-6 | userspace to networkd over a threshold (proposed 20 s), listing the five slowest units before networkd | info | the units named, with known notes (below) |
   | AL-BOOT-7 | the boot loader random seed or `/boot` readable by every user | info | mount `/boot` with `fmask=0077,dmask=0077` |

4. **Known notes, not alerts.** `ldconfig.service` and `systemd-update-done` mean the first boot after a package change, which is expected after an
   upgrade. `systemd-nsresourced` is named with its cost. A note appears in doctor and in AL-BOOT-6's text, never as an alert of its own.
5. **Where it shows.**
   - `dmzctl doctor`: a *boot* section with the timings, the findings and the recommendations.
   - `GET /v1/alerts`: the alerts.
   - `/metrics`: `dmz_boot_seconds{stage="kernel|userspace|pre_networkd|online_after_networkd|total"}` and `dmz_boot_finding{id}`, so Grafana tracks
     boots over time across a fleet.
   - The Q-LOG-4 event namespace keeps one summary line per boot, so the history survives on flash with almost no writes.
6. **Thresholds** are constants first, with config keys later only if a field unit needs them.

## Decision

Owner (2026-11-28), verbatim: "Let's go ahead and build the boot time alerting, and it can be within dmzd."

Option C as recommended: the daemon runs the check once per boot, after the boot has finished, and feeds the alert engine, `dmzctl doctor` and `/metrics`,
with AL-BOOT-1 to 7 and the thresholds proposed above as constants.

## Actions

- [x] Spec: R-ALERT-9 (alerts.md), R-DOC-8 (doctor.md), the alert rows (ALERT-CATALOGUE.md), the metrics (OBSERVABILITY.md) (2.0.27).
- [x] `internal/boothealth` with the sysdscan startup parser ported; the daemon hook (`api.CheckBoot`); doctor's boot section; the metrics (2.0.27).
- [x] Rig phase Z: check dmzd's verdict against the scan (`sysd.dmzd_agrees`, tests/rig/sysdscan.py); first run waits for the owner's go.
- [x] The install guide's host checklist (INSTALL.md, *Running dmzd in a virtual machine*) (from docs/ci/PROXMOX-TUNING.md, "Boot stalls"), which the AL-BOOT-2 and AL-BOOT-3 texts point to.
