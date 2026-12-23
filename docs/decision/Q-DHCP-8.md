---
id: Q-DHCP-8
title: "Overriding DNS servers and the TFTP boot server in DHCP, for a zone and for a reservation"
status: decided
raised: 2026-12-22
decided: 2026-12-22
decider: owner
blocks: []
spec: [dhcp.md R-DHCP-16, config.md R-CFG-14, config.md R-CFG-52, validation.md R-VAL-442]
related: [Q-DHCP-2]
issues: []
superseded_by:
kind:
---

# Q-DHCP-8: Overriding DNS servers and the TFTP boot server in DHCP, for a zone and for a reservation

Decision: An `options` mapping on the zone, a relay subnet and a reservation sets DNS servers, TFTP server and boot file (reservations also NTP, domain).

## Question

The zone's option 6 was always this box (or the VIP), and nothing set options 66 and 67; only a relay subnet could replace 6, 42 and 15. The
field needs other DNS servers and a TFTP boot server, per zone and per reservation.

## Options

- The owner asked for the feature itself; the choices were the shape. Chosen: the relay subnets' existing `options` mapping, on all three levels.

## Decision

Owner (2026-12-22), verbatim: "we need to be able to override tftpboot servers,a nd we need to be able to override dns servers - we ned to be able ot override this for reservations as well."

The zone takes `options: {dns_servers, tftp_server, boot_file}` (its NTP has `ntp_servers` and its domain is node.yml's); a relay subnet's
`options` gain `tftp_server` and `boot_file`; a reservation takes `options` with all five. `tftp_server` is option 66 and, for an IPv4
address, `next-server`; `boot_file` is option 67 and the BOOTP file field (PXE ROMs read the header fields).

## Actions

- [x] R-DHCP-16; R-CFG-14, R-CFG-52, R-VAL-442 name the keys; validation, model, Kea render; TestDhcpOptions_RDHCP16_Validation,
      TestKea_RDHCP16_Overrides (kea-dhcp4 -t accepts the result); docs/snippets/dhcp-zone.yml (2.5.30).
