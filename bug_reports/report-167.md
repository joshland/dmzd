# report-167: An IPv6 address on a plain interface is disabled by sysctl and has no neighbour discovery

**Status:** fixed in 2.5.17
**Found:** 2026-12-21, by the new rule matrix (TestNetns_RFW54_RuleMatrix): a pass rule for IPv6 to the box on a plain interface never counted
**Issue:** -
**Area:** model (`internal/model/model.go` `IPv6On`), and through it the sysctl file and the firewall's input chain
**Requirements:** R-NET-17, R-FW-51, R-V6-8
**Severity:** high for a box whose only IPv6 is on `interfaces` (a management or storage network, a dummy loopback): the address is accepted
and rendered but unusable, both for the box's own connections and for a rule that opens it; none for a box with IPv6 on the WAN or a zone

## What happens

`interfaces` (R-NET-17) accepts IPv6 addresses, and networkd puts them on the device. But `IPv6On()`, which decides whether the box uses IPv6,
looked only at prefix delegation, the WAN and the zones. On a box whose only IPv6 is on a plain interface:

1. the sysctl file writes `net.ipv6.conf.all.disable_ipv6 = 1` ("IPv6 is out of scope for v1"), so the kernel turns the address off;
2. the input chain has no ICMPv6 neighbour discovery rule, so even with IPv6 enabled no neighbour can resolve the box's address, and the box
   cannot resolve its neighbours (their advertisements are dropped), so neither a rule that opens the interface nor the box's own connections
   out of it work.

## The fix

`IPv6On()` also counts an IPv6 address on any `interfaces` entry, the dummy loopback (Q-NET-12) included. The rest follows from that one
predicate: the sysctl file keeps IPv6 on, the input chain gets the neighbour discovery and ICMPv6 error rules and the IPv6 echo limit,
dnsdist listens on `[::]:53` (the firewall still decides who reaches it), and conntrackd syncs IPv6-ICMP.

No golden changes: no example has a plain interface.

## Proof

- TestNetwork_Report167_InterfaceIPv6TurnsIPv6On: the sysctl file keeps IPv6 on and the input chain has neighbour discovery (fails before the fix).
- TestNetns_RFW54_RuleMatrix, rows "IPv6: ens21 to self tcp/8082" (pass, the rule's counter counts) and its control (drop), on a real kernel.
