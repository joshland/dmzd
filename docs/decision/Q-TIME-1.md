---
id: Q-TIME-1
title: "Time management on the host: chrony, an internal NTP server for the LAN zones"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: []
spec: [docs/spec/dhcp.md, docs/spec/firewall.md, docs/spec/alerts.md]
related: [Q-NET-4, Q-HA-4]
superseded_by:
---

# Q-TIME-1: Time management on the host: chrony, an internal NTP server for the LAN zones

## Question

Owner, 2026-11-13: "Change notice: we need to have time management on the host as well.  Please recommend a service which can provide NTP internally."

Which service, with which defaults, and how do LAN clients learn about it?

## Context

dmzd renders no time configuration. `docs/spec/dhcp.md` R-DHCP-5 says "No other option (NTP, MTU, static routes, search list) is rendered". A standby has no route to the internet for its own NTP (Q-HA-4, R-SW-35). `lan` is a mapping or a list of LAN zones, so the server and the DHCP option apply per zone.

## Options

chrony (serves and syncs, steps after outages, `orphan`/`local` fallback, `chronyc` for doctor); systemd-timesyncd (client only); ntpd (larger, worse record); OpenNTPD (fewer features).

## Recommendation

chrony. Default upstreams: pool plus `time.cloudflare.com` (NTS where available); a `time` section in the schema; the NTP server on by default; DHCP option 42 pointing at the gateway; rig upstream the coordinators.

## Decision

Owner (2026-11-13), verbatim: "Do we support multiple internal/lan zones? Chrony acceptable, default 1. is good.  2. is good, ntp server is recommended dfault 3. coordinator nodes good as "sources" clic, cliw, sa-isp.   Defaults to enabled, defaults to dhcp, dhcp should allow option 42 override and if time on the firewalls is disabled this should generate a warning.  Default behavior should not push time to client if the admin disalbes it on dmzd and doens't specify an external time provider."

So:
- **Service: chrony.** It syncs the host and serves NTP to the LAN zones (UDP 123 accepted only from served zones, never on the WAN).
- **Default upstreams (1):** the pool plus `time.cloudflare.com` (NTS where available), replaced by the admin's own list.
- **Schema (2):** a `time` section; the NTP server is on by default (recommended default). Adding the key to `reference/gateway.schema.json` is taken as covered by "2. is good"; the file stays the owner's, so the edit is one named change in the implementing commit.
- **Rig (3):** the coordinators clic, cliw and sa-isp are the upstream sources, so rig runs never use the internet.
- **Enabled by default; DHCP hands it out by default:** option 42 (ntp-servers) is rendered per zone with the zone's service address (the VIP under HA). `dhcp` allows an option 42 override (the admin's own server list).
- **Warning:** when time is disabled on the firewall, validation and doctor raise a warning.
- **Disabled and no external provider:** option 42 is not pushed to clients. With the admin's own external provider given (the override), that is pushed even when dmzd's server is off.

### Amendment (owner, 2026-11-13)

Owner, verbatim: "time service on the firewlal is required for a good life, I don't think we should be able to disable it, but the admin must be able to override the servers list.  The dhcp option should follow as specified.  Drift between HA pairs should cause errors.  A time-based token in ha-check packets might be an efficient way to measure."

This **supersedes** the "disabled" parts of the decision above:
- **Time service cannot be disabled.** chrony always runs and the host's clock is always managed; there is no `time.enabled: false`. The admin overrides only the **servers list** (`time.servers`); the default list applies when it is empty or absent.
- So the "time disabled" warning and the "disabled and no external provider: nothing pushed" rule do not arise. Validation refuses a `time` section that tries to turn the service off.
- **DHCP option 42 follows as specified:** on by default, the zone's service address (the VIP under HA), with the per-zone override.
- **Drift between the nodes of an HA pair is an error** (a finding and an alert, not a warning). The measure proposed: a time-based token in the HA check packets. The frames of the HA link already carry a timestamp that is dropped beyond 10 s (docs/contracts/ha-lease.md, ha-guard.md); the implementation records the offset (peer timestamp minus receipt time, corrected for the one-way delay) from every accepted frame, keeps a smoothed value, and raises the error above a threshold well below the 10 s drop, so drift is reported before frames start being refused. The threshold and the alert id are for the implementing requirement (R-TIME-n, `docs/ALERT-CATALOGUE.md`); chrony's own offset (`chronyc tracking`) is a second, independent reading in `dmzctl doctor`.

## Actions

- [ ] Spec: R-TIME requirements (new `docs/spec/time.md` or a section of network.md), R-DHCP-5 amended (option 42), firewall input rule for UDP 123, contract if an interface changes.
- [ ] Goldens change (option 42, chrony config, firewall rule): `make golden-update` with a named test per CLAUDE.md, rows in GOLDEN-CHANGES.md and DEVIATIONS.md.
- [ ] Alert/finding ids in `docs/ALERT-CATALOGUE.md` (clock unsynchronised; HA peer clock drift, error level).
- [ ] HA: the offset measure from the existing frame timestamps, the threshold, a rig block that skews one node's clock.
- [ ] Rig: chrony on every node; sources clic, cliw, sa-isp; a LAN client reads the time over DHCP option 42.
- [ ] Open point for the implementation: the pool and Cloudflare defaults need a WAN route; a standby follows the active node (R-SW-35), with an `orphan`/`local stratum` fallback so the LAN stays consistent.
