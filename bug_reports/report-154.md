# report-154: `firewall.publish` accepts the HA peer's own LAN address on a VIP pair

**Status:** fixed in 2.5.8
**Found:** 2026-12-17, internal security review of 2.5.7
**Area:** validate
**Requirements:** R-FW-50
**Severity:** medium: the peer's management could be published

## What happens

2.5.7 refuses the firewall's own and shared addresses as a published server, but a VIP pair's document does not name the peer's own LAN address.

## Expected

An HA pair that publishes knows the peer's address and refuses it.

## Fix and test

An HA pair with `firewall.publish` (not split-ha) needs `ha.peer_lan`, checked as for `advertise_peer`. TestPublish_RFW50_HAPairNamesItsPeer. Open: the peer's addresses in other LAN zones (R-FW-50 gap). Decision: [Q-SEC-10](../docs/decision/Q-SEC-10.md).
