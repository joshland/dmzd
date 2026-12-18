# report-152: `firewall.publish` accepts an address of the firewall itself

**Status:** fixed in 2.5.7
**Found:** 2026-12-17, internal security audit of 2.5.6
**Area:** validation
**Requirements:** R-FW-47, R-API-8; new R-FW-50
**Severity:** medium: a service that is closed from the WAN could be published

## What happens

The server of a published name must be in the LAN, and the firewall's own LAN address is.

## Expected

A published server is a machine behind the firewall.

## Fix and test

The node's, the peer's and the shared addresses are refused. TestPublish_RFW50_NeverTheFirewallItself. The peer's LAN address is known only where the document names it. Decision: [Q-SEC-9](../docs/decision/Q-SEC-9.md).
