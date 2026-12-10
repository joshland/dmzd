# report-121: an IPsec site-to-site tunnel with both SAs up carries no traffic between the sites' LANs

**Status:** open (diagnostics added to phase IP; cause not yet known)
**Found:** 2026-12-10, rig run 1475 (phase IP, first rig run of the IPsec data path)
**Area:** ipsec, namespaces
**Requirements:** R-IPSEC-6, R-IPSEC-20, R-VPN-8
**Severity:** high for IPsec users: the tunnel negotiates and nothing crosses it

## What happens

hosta (rig-1, VIP-HA master) and hostc (rig-2) both hold an IKE SA and a child SA for tunnel `ip`; the XFRM interface is in the namespace
`ipsec` and not in the main one. From the clients, every probe across the tunnel fails both ways (ping, http, the tcp/9000 banner, a 1300-byte
DF ping); the policy's tcp/22 denial holds. hostc's WAN NIC carried 1 ESP/IKE packet and 1 packet with an inner LAN address during the
probes, so at least one LAN packet left in the clear instead of entering the namespace. After soft and hard failover the new master
negotiates the SA again (`sa-new` PASS), and the same probes fail. The client-side outage counters show no traffic from the first probe on
(149 s gaps from 0).

The local bed (tests/ipsec/bed-dmzd.sh) passes, but it pings between the site namespaces only; the path a LAN client takes (main namespace,
transit link, namespace `ipsec`, XFRM interface) is not in it. Phase X runs the same path over WireGuard and passes.

## Next

The next phase IP run prints routes and rules of both namespaces, the XFRM interface's counters, the SAs' byte counts and the policies on
both holders (`s2s diag` in the job log). Then the cause, a test in the local bed that sends from the main namespace through the transit
link, and the fix.

## Related

report-120 (the same run: status could not read charon).
