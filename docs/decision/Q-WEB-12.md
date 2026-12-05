---
id: Q-WEB-12
title: "webbs as feature boxes: a status box per feature (grey, green, yellow, red) that is also the navigation; zones on the workstation, NICs on the device; secrets stored from the device"
status: open
raised: 2026-12-04
decided:
decider: owner
blocks: []
spec: [spec/webbs.md, spec/security.md, spec/time.md, spec/acme.md, spec/ipv6.md, spec/dns-names.md]
related: [Q-WEB-4, Q-WEB-6, Q-WEB-7, Q-WEB-8, Q-HA-39, Q-NET-9, Q-MIG-5]
superseded_by:
---

# Q-WEB-12: webbs as feature boxes

Decision: Not decided. The owner's direction (feature boxes, `dmzctl config import` and `export`) is recorded below; eight points need an answer before the spec is written.

## Question

The owner has reviewed the new webbs design system (PR #1, merged 2026-12-04) and wants to change the format of the whole page, not only its look. The direction, verbatim (owner, 2026-12-04):

"The new changes are pretty good, but I think that I want to change the format. Each feature of dmzd should have a small status box on the right side. I will probably forget some of them, but let's try. Zones, Routing, DNS, DHCP, Loki, Prometheus, Management, VIP, NAT, SNAT, HA. On the devices zones should be trivial to associate with interfaces. On the workstation, we don't care about the interfaces, only zones. I think that the boxes should be green, yellow, red, or grey. If we disable a feature it should turn grey. If we have a good config, it should turn green, if it's partial, it should turn yellow. The boxes also become a navigation tool. We can flip between features. HA should have a mode feature and it should change the name of the box. Default HA to grey, offer standalone, Shared-HA, VIP-HA, and Split-HA. We will also need Time. Importing the OpnSense/pfSense configurations should port configurations to the various settings areas. On the workstation, a Zone will not be associated with a NIC. On the device, Zones will be associated with NICs. webbs from the device should be able to store secrets on the device. in --workstation, it should only leave us with commands to setup secrets. We'll also need IPv6 Tunnels, DynDNS, and potentially LetsEncrypt."

## Context

Today webbs is one enforced flow of four steps (Device, Import, Walk, Review; R-WEB-46, R-WEB-49, Q-WEB-6 option B) with a fixed order of areas. A feature the admin does not use still appears as a step. A secret never passes through webbs (Q-WEB-4, R-WEB-37: no password field, the page names the `dmzctl secret set` command). Workstation mode (R-WEB-56, Q-WEB-7) already ends on a target that is not the machine.

What the direction asks for, in the order of the spec:

| Part | What it means | Touches |
|---|---|---|
| Feature boxes | One box per feature on the right of every page: Zones, Routing, DNS, DHCP, Time, Management, VIP, NAT, SNAT, HA, Loki, Prometheus, and later IPv6 tunnels, DynDNS, Let's Encrypt. Each shows grey, green, yellow or red and is a link to that feature's editor. | R-WEB-46, R-WEB-49 (the fixed walk order is replaced by free navigation) |
| Four colours | grey = the feature is off or not present; green = enabled and the whole configuration validates; yellow = enabled but partial (a value missing, a check warns, an import line still to review); red = the validator refuses it or a conflict is open. | the core validator, the checks of R-WEB-51 |
| HA is a mode | One box whose name is its mode: grey "HA" (default, off), "Standalone", "Shared-HA", "VIP-HA", "Split-HA". | R-WEB-5, R-WEB-6, R-HA-*, [SPLIT-HA.md](../dev/SPLIT-HA.md) |
| Zones and NICs | On the **device** a zone is tied to an interface (the pick is trivial: a list of the box's NICs per zone). On the **workstation** (`--workstation`) a zone has no NIC at all; the NIC binding is made on the device. | R-WEB-12, R-WEB-56, R-WEB-62 |
| Import | The *Sense import (R-WEB-16) fills each feature's editor (zones, routing, DNS, DHCP, NAT, VIP, tunnels, ...) instead of walking areas one at a time; each box shows what the import filled and what is left. | R-WEB-48, R-WEB-49, Q-MIG-5 |
| Secrets | **On the device**, webbs can store a secret on the device. **In `--workstation`**, webbs stores nothing and ends with the commands that set the secrets. | Q-WEB-4, R-WEB-37, R-SEC-* |
| New features | Time (spec exists: time.md), IPv6 tunnels (HE tunnel exists: ipv6.md), DynDNS (no spec yet), Let's Encrypt (acme.md: R-ACME-1 to 4, 6, 7 built; wiring R-ACME-5, 8 to 10 planned). | new editors |

### Second message, the same day: `dmzctl config import` and `export`

Owner (2026-12-04), verbatim: "this split means that we can generate a new dmz config with webbs on the workstation, and then import it into dmzd, or use it to create the terraform project. we'll need a dmzctl config import command. "dmzctl config import", "dmzctl config export" -- this can be used to move dmzd config between devices, and import webbs-based configurations into dmzd. When we import, we should require the user to associate zones with interfaces, and prompt for secrets. If secrets are empty, apply should probably give us errors."

What it adds (my reading, to be confirmed):

- **The workstation document is the portable one.** It holds zones and features and no NIC (the rule above), which fits the two files of [Q-CFG-11](Q-CFG-11.md): the workstation writes `dmzd.yml`; `node.yml` (interfaces, MACs, the box's identity) is made on the device.
- **`dmzctl config export`** writes this box's configuration as a portable document: zones and features, no interface bindings, no secret values, only the names of the secret files. It moves a configuration between devices.
- **`dmzctl config import FILE`** takes an export or a webbs workstation document. It refuses to finish until every zone is bound to an interface of this box (prompted, or `--zone NAME=IFACE`), then prompts for each secret the document names (never on the command line, never echoed), and writes `node.yml` and `dmzd.yml`. It validates before writing, as `dmzctl migrate` and the restore do, and applies nothing by itself.
- **Apply refuses an empty secret.** Today a missing HA secret file is an error (R-APPLY, validation.md); the rule becomes general: every secret file the configuration references must exist and be non-empty, or `dmzctl apply` fails naming the file and the command that sets it.
- **Terraform.** The same document is what the Terraform ending (R-WEB-62) takes, so one workstation document feeds either an import or a Terraform project.

Open points this raises (added to the four above):

5. **What the export carries.** A: `dmzd.yml` content only (portable; the importer binds zones and prompts for secrets). B: also `node.yml` (a clone of a box; interface names and MACs are then wrong on another device).
6. **Binding zones on import.** A: prompt per zone with this box's NICs listed, flags for scripts (`--zone`). B: flags only. Recommended: A.
7. **Empty-secret rule scope.** Every referenced secret (HA, IPsec, the HE tunnel, DynDNS, ACME account, API tokens), or only the ones the box cannot run without. Recommended: all referenced, with an explicit `optional` marking in the schema for the rest.
8. **Relation to existing commands.** `dmzctl backup` and `restore` keep the whole-box case (R-CLI-52, with state and secrets); `dmzctl migrate` stays the *Sense importer; `config import` takes dmzd's own format. Recommended: yes, three distinct commands.

## Options

Four points conflict with a decision already made or are not defined. Each has a recommendation.

1. **Navigation and the enforced flow (Q-WEB-6).**
   - A: the boxes replace the four steps; any feature can be opened at any time; the final review (R-WEB-50) stays as the single exit and refuses while any box is red.
   - B: keep the four steps and add the boxes only as a status display.
2. **Secrets on the device (against Q-WEB-4).** The page must not carry a secret in an HTTP form (Q-WEB-4's reason: the server process and the browser history). Ways to store one from the device:
   - A: the console client of webbs (R-WEB-53) asks for the secret on the terminal, as it asks for the sudo password today (R-WEB-9), and writes it root-owned, mode 0600, to the path the configuration names; the web page shows only the box and the state (set or not set).
   - B: a password field on the page, posted over the self-signed TLS to the local server, which writes it through the sudo path.
   - C: keep Q-WEB-4: webbs only shows the command on the device as well.
3. **What yellow means.** Proposed: the feature is enabled and every value it needs is set, but a check warns (R-WEB-51), an import line is still marked "to review", or an optional value is missing. Red is a validator error or an open device-versus-import conflict (R-WEB-48). Grey is "disabled", and a feature that does not apply to the chosen HA mode (for example VIP in standalone) is grey with the reason.
4. **New feature scope.** DynDNS has no spec; Let's Encrypt wiring is planned (Q-SEC-7). Do both get an editor in the first change, or only boxes that show "not built" in grey until the spec exists?

## Recommendation

1. A. The boxes are the navigation; the exit keeps its gate, so "any order" never means "unchecked".
2. A. It keeps the secret off HTTP and out of the browser, the same rule as the sudo password, and the workstation prints the `dmzctl secret set` commands (which R-WEB-62 already does by name).
3. As proposed.
4. Boxes first for DynDNS and Let's Encrypt (grey, "not built"), editors when their requirements exist; Time and IPv6 tunnels get editors in the first change because their spec is built.

Work order after the answer: the spec change (a new R-WEB for the box model, amending R-WEB-46 and R-WEB-49 and, if option 2 A or B, R-WEB-37), then the page, the colour rules as one pure function over the validator's result with a table test, the HA mode box, the zone-to-NIC editor, the import mapped onto the editors.

## Decision

Not decided.

## Actions

- [ ] Owner answers points 1 to 8.
- [ ] Spec: `dmzctl config import` and `export` (cli.md), the empty-secret rule (validation.md, apply.md), the box model, the four colours, the HA mode names, the zone and NIC rule per target, the secret path.
- [ ] Amend R-WEB-46, R-WEB-49 and R-WEB-37 as the answers require; DEVIATIONS only if output changes.
