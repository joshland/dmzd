---
id: Q-WEB-6
title: "One predictable webbs flow: device first, then the *Sense import as a migrator, then a final review"
status: decided
raised: 2026-11-20
decided: 2026-11-20
decider: owner
blocks: [R-WEB-32]
spec: [spec/webbs.md]
related: [Q-WEB-2, Q-WEB-5, Q-MIG-3]
superseded_by:
---

# Q-WEB-6: One predictable webbs flow

## Question

What is the one fixed order of the webbs session for a *Sense migration, and how does webbs enforce it and tell the admin what to expect?

## Context

Owner, 2026-11-20 (field use of 1.40.4x): "the flow is still awkward. We must focus on device configuration. The flow must be predictable. I tried several methods - I did a raw config + immediate import, then I tried to setup the general device settings - wan/lan/ha, ip addresses, before clicking import. The proper flow for import is to accept the device style and configure basic lan/wan/ha config, and once we have the hostnames and basic operations details, treat the *Sense like a config migrator. Once we have walked through the import settings, then we return to a final state where we can look at the overall. We also need to enforce this for the client and give good expectations to the admin who is handling the migration."

Today webbs has two entry points that reach the same editor in different states (the network-plan form, then import; or import straight into the editor), so what is already decided about the device (interface roles, addresses, HA link, hostnames) depends on the path taken. R-WEB-32 and R-WEB-45 made each step safe, not the order fixed.

## Options

- A. Keep both entries; add a banner that says what is missing. Cost: the order stays the admin's guess.
- B. One linear flow with named steps, each reachable only after the one before it is complete: **1 Device** (device style: standalone, static-VIP pair, shared-WAN pair; the WAN, LAN and HA interfaces and addresses, hostnames and node names; the pair is paired here), **2 Import** (the *Sense export is converted in the browser, R-WEB-16, and treated as a migrator on top of the device: it may fill policy, NAT, DHCP, DNS, VPN, routes, never the device settings of step 1 unless the admin asks), **3 Walk the import** (one screen per migrated area: mapped, review, not migrated, each with accept, change or skip), **4 Overall review** (the whole document per node, the diff against the converted file R-WEB-44, validator result, then save, install and takeover, R-WEB-33). A step indicator on every page, a *what happens next* paragraph per step, and a refusal page, never a dead end (R-WEB-45), when a later step is opened early.
- C. B, and a raw-config entry (paste or load a `gateway.yml`) kept as an expert path that skips steps 2 and 3 but not 1 and 4.

## Recommendation

B, with C's expert path. Step 1 is the existing form (R-WEB-4 onward) made mandatory; step 3 is the existing structured editors (R-WEB-36) ordered by area; step 4 is the existing review-and-edit page. The state file (R-WEB-42) records the step, so a restart resumes at the right one. The conversion of step 2 must not overwrite what step 1 decided: a conflict is shown in step 3 as a choice. The expectations text per step (what it asks, how long, what is changed on the box and what is not until the final install) is part of the requirement, and it is also shown on the console flow of the client (the `dmzd-webbs` terminal dialog, R-WEB-21 to 23), which follows the same four steps.

## Decision

Owner (2026-11-20): "q-web-6: option b looks nice and accurate".

**Option B**: one linear, enforced flow, Device, Import, Walk the import, Overall review, with a step indicator and a *what happens next* text per step in the page and in the console client, resumable from the state file, and step 2 never overwriting step 1 without a choice. Option C's raw-config expert path was not part of the answer: it is **not built** unless the owner asks for it (a raw config still enters through the editor's paste, R-WEB-32, but only after step 1).

## Actions

- [x] Owner confirmed option B (2026-11-20).
- [ ] Then: spec (webbs.md, new requirements from R-WEB-46), named tests for the step order and refusals (open a later step early, restart mid-flow), golden text for the per-step expectations, the build.
