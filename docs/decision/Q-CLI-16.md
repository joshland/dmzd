---
id: Q-CLI-16
title: "The takeover suppresses what competes with dmzd, instead of refusing and asking the admin to do it"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-CLI-67, R-CLI-68]
spec: [spec/cli.md, spec/apply.md]
related: [Q-CLI-12, Q-CLI-15, Q-WEB-3, report-40]
superseded_by:
---

# Q-CLI-16: The takeover suppresses what competes with dmzd

## Question

On Arch the takeover (`dmzctl host takeover`, and `bootstrap`, which calls it) left `systemd-resolved` running, and a foreign process on port 53 stops the apply when `dnsdist` cannot bind
(report-40). The first fix was a preflight that refuses the takeover and tells the admin to stop the other service. Should the takeover refuse, or deal with it?

## Context

- Today the takeover disables NetworkManager and starts systemd-networkd; port 53 in use is an `info` row of `host check` and is ignored by the takeover (R-CLI-52). The apply frees the `systemd-resolved` stub
  when DNS is on (R-APPLY-39) and stops resolved at the end only when `dnsdist` is active (R-APPLY-40).
- A refusal is safe but leaves the work to the admin on a box that is being turned into a firewall.

## Options

- A. Refuse (FIX row) when a foreign process holds a port dmzd needs; the admin stops it.
- B. The takeover suppresses what competes, reversibly until the admin confirms, and refuses only what it cannot suppress.

## Recommendation

B, with a fixed list of what it never touches (ssh, dmzd's own units) and an explicit exemption flag.

## Decision

Owner (2026-11-21), verbatim: "Takeover should be a commanding process that ruthlessly suppresses non-dmzd services to the best of it's ability."

Context of the answer, owner (2026-11-21), verbatim: "We know that port :53 being bound will cause a hard stop which prevents take over, that should either be dealt with directly by the script or create an errors in validate. If the current process is already dnsdist, we don't care. If it's not, and we're using dns, then we care very much"

Option B. What that means (the details are mine, to be confirmed or changed by the owner when built):

1. **Suppress, do not refuse.** The takeover stops, disables and (on confirm) masks the units that compete with what the configuration turns on, and says what it did, one line each. It refuses (F1, nothing changed) only for what it cannot suppress.
2. **What competes** is decided from the configuration: known network managers (NetworkManager, netctl, connman, wicd); with `dns` on, any DNS server (`systemd-resolved`, dnsmasq, unbound, named/bind, pdns, stubby) and any other owner of port 53; with DHCP serving on, any DHCP server (dhcpd, dnsmasq, a foreign Kea) and any other owner of udp 67; with the time service on, other NTP daemons (systemd-timesyncd, ntpd) and other owners of udp 123; with a firewall, other firewall managers (firewalld, ufw, iptables.service, nftables rules not owned by dmzd); with routing on, other routing daemons (frr, quagga) and other owners of tcp 179. A listener whose unit is unknown is stopped through its unit (found from its cgroup); a plain process that is not a unit gets SIGTERM, then SIGKILL after a grace period.
3. **Never touched:** sshd and the management session, dmzd and every `dmz-*` unit, `dnsdist` and the other services dmzd renders, the process running the takeover. `--keep UNIT` exempts one unit by name; a kept unit that still holds a needed port is then a refusal with the reason.
4. **Reversible until confirmed.** Everything suppressed is written to a manifest; the rollback (the dead-man timer, `host rollback`) re-enables and restarts what was stopped and unmasks what was masked, as it does for NetworkManager (R-CLI-52, R-CLI-53). Confirm masks what was suppressed, so a package update or a reboot does not bring it back.
5. `dmzctl host check` says, per row, what the takeover will suppress (not `FIX`), and `FIX` only for what it cannot or may not suppress. `dmzctl validate` stays a pure configuration check.

## Actions

- [x] Owner answered (2026-11-21).
- [ ] Spec: R-CLI-68 (the suppression: the list, the manifest, the rollback, `--keep`), R-CLI-67 (the port 53 check reports what will be suppressed), R-CLI-52 amended.
- [ ] Built with named tests; report-40 closed by it.
