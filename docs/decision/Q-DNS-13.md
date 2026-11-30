---
id: Q-DNS-13
title: "Dynamic DNS: an on/off switch per name, and dmzd running and checking the update itself"
status: decided
raised: 2026-11-29
decided: 2026-11-29
decider: owner
blocks: []
spec: [docs/spec/dns.md (R-DNS-25, R-DNS-27, R-DNS-29), docs/admin/ALERT-CATALOGUE.md, docs/spec/alerts.md]
related: [Q-DNS-11]
superseded_by:
---

# Q-DNS-13: Dynamic DNS: an on/off switch per name, and dmzd running and checking the update itself

## Question

Owner, 2026-11-29, after report-75 (every Route53 update failed with HTTP 403, seen only in the unit's journal): "ddns should have an
enabled/disabled option, and dmzd should control / check the ddns entry service not make the user do it."

Two things to decide: the shape of the switch, and what "dmzd controls and checks it" covers.

## Context

Today (R-DNS-25, R-DNS-27): any `ddns` entry installs `dmz-ddns-update.service` and its 5 minute timer. A name can only be stopped by removing its
entry. After an apply the first update waits for the timer, up to 5 minutes. A failed update is a line in the unit's journal and a `FAILED` row in
`dmzctl ddns status`. No alert is raised and `doctor` says nothing, so the admin finds out by running `systemctl` and `journalctl` by hand. In the field
the names stayed stale and nothing told the admin why.

## Options

**The switch**

- **S-A.** `enabled: false` on an entry (default `true`). The entry stays in the document but is never sent. `status` shows it as `disabled`. When no
  entry is enabled, the unit and timer are removed, as if there were no entries. Add `dmzctl ddns enable NAME` and `dmzctl ddns disable NAME`, through
  the edit path. Cost: one key and two commands.
- **S-B.** One switch for the whole list. `ddns` would have to become a map (`ddns: {enabled, names: [...]}`), which breaks every document that has
  `ddns` today. Cost: a schema change for little gain over S-A.

**dmzd runs and checks it**

- **C-A.** Keep the confined systemd unit and timer, as today, and add the following:
  1. **After an apply:** an apply that adds, changes or enables an entry starts the update at once and prints each name's result in the apply output.
  2. **When the WAN address changes:** the daemon starts the update at once (it already watches the WAN address for AL-WAN-2), instead of waiting for the timer.
  3. **Alerts:** the alert engine reads `/var/lib/dmz/ddns.json` and the timer's state.
     - AL-DDNS-1 (problem, warning, subject the name): an enabled name's last update failed and it is still failing after 15 minutes. The reason is the provider's answer, for example `HTTP 403 AccessDenied ... set the hosted zone id as zone`.
     - AL-DDNS-2 (problem, warning): entries are enabled but the timer is not active.
     - Both clear by themselves when the condition ends.
  4. **doctor:** a `ddns` line (failed names, the timer).
  5. **status:** `dmzctl ddns status` shows `enabled` and the timer.

  Cost: moderate, because each piece reuses parts that exist (the edit path, the engine, `addrwatch`, `doctor`).
- **C-B.** The daemon does the updating itself, with no unit or timer. It reacts to address changes at once and owns the retries. Cost: the update
  then runs inside dmzd rather than in a unit with no capabilities (SR-027), and the tested unit path is thrown away.
- **C-C.** Only items 1 and 4 of C-A (an update after an apply, and a doctor line). Failures between applies still go unseen.

## Recommendation

S-A and C-A. The per-name switch keeps every document that has `ddns` today valid. C-A covers the complaint: the admin never starts or inspects the
unit by hand, a failure shows up as an alert that names the cause, and an address change is sent within seconds. The update itself keeps its
sandbox. In an HA pair, only the MASTER sends, as today (R-DNS-27), and only the MASTER raises AL-DDNS-1.

## Decision

Owner (2026-11-29), verbatim (the answers chosen to the three questions put in the session):

- The switch: "One for the whole list"
- dmzd's part: "Keep unit, dmzd drives it (Recommended)"
- The list form `ddns` has today: "Still accepted (Recommended)"

What it means:

- **The switch (S-B).** `ddns` may be a map, `{enabled: true|false, names: [<entry>, ...]}`, where `enabled` defaults to `true` and each entry is
  as in R-DNS-25. The plain list form stays valid and means enabled, so no document breaks. `dmzctl ddns enable` and `dmzctl ddns disable` set
  `enabled` and write the map form. `add` and `remove` write the map form too. With `enabled: false` (or no names) the unit and timer are not
  installed, an update does nothing and says why, and `status` shows `disabled`.
- **dmzd's part (C-A).** As in C-A above:
  - the update runs at once after an apply that changes `ddns`, and its result is printed;
  - the daemon starts it when the WAN address changes;
  - AL-DDNS-1 and AL-DDNS-2 are raised (on the MASTER only, in an HA pair);
  - `doctor` gets a `ddns` line, and `status` shows `enabled` and the timer.

## Actions

- [x] R-DNS-25: the map form with `enabled`, the list form still accepted; R-DNS-29: `ddns enable` / `ddns disable`, add and remove write the map form (2.0.32)
- [x] R-DNS-30: the update after an apply (handler `update ddns`, R-APPLY-29 row 19) and on a WAN address change; R-DNS-27: `status` shows on/off and the timer, a changed setting is sent again (2.0.32)
- [x] AL-DDNS-1 in docs/admin/ALERT-CATALOGUE.md and R-DNS-30; the doctor line `ddns` (2.0.32). AL-DDNS-2 was not added: the timer is a started
  service of the plan, so AL-SVC-1 already fires for it (subject `dmz-ddns-update.timer`), and a second alert would say the same thing twice
- [x] docs/admin/DDNS.md (2.0.32)
