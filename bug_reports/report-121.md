# report-121: an IPsec site-to-site tunnel with both SAs up carries no traffic between the sites' LANs

**Status:** fixed in 2.1.68, proven on the rig (cross-rig phase IP, run 1513)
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

## Cause

Run 1491's `s2s diag`: both SAs installed with 0 bytes; LAN traffic reached the namespace `ipsec` and its route to the XFRM interface; the interface
counted TX errors and sent nothing. The XFRM interface hands the plaintext to the main namespace's `postrouting` with the WAN NIC as the output
device before the encryption; dmzd's R-NAT-8 guard (`oifname <wan> ip saddr @lan_nets drop`) read it as a LAN source leaving on the WAN and
dropped it. WireGuard encapsulates through its own socket and is not affected; the local bed passed because it did not load dmzd's main
ruleset and its site addresses were not in `lan_nets`. Reproduced in the bed (the guard's counter took every packet), then fixed.

## Fix and test

R-IPSEC-25: with IPsec tunnels, the NAT `postrouting` chain begins with `rt ipsec exists accept` and the guard has `rt ipsec missing`. Test
TestIPsec_RIPSEC25_EncryptedPacketsKeepTheirSource; the bed now sends from the firewall's LAN through the transit link with dmzd's ruleset loaded
(fails on the old dmzd). Golden: 3 files.

## Before the fix (kept)

The next phase IP run prints routes and rules of both namespaces, the XFRM interface's counters, the SAs' byte counts and the policies on
both holders (`s2s diag` in the job log). Then the cause, a test in the local bed that sends from the main namespace through the transit
link, and the fix.

## Related

report-120 (the same run: status could not read charon).
