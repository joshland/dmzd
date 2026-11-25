# report-59: an apply that turns IPv6 off strips the HA overlay's inner address, and Kea's restart fails

- **Status:** fixed in 1.40.99 (rig proof open: the next soak setup after an IPv6 run)
- **Found:** 2026-11-25, rig run 815 (the soak on rig-1, 1.40.97): `S.apply.health` FAIL on hosta (`role rc=1 in 84s`), then every pair check of
  the soak failed (`S.B.pair`, `S.client.vip`, `S.client.nat`, `S.S.holders`, `S.S.outage` 2402 s)
- **Area:** apply (the overlay step), network
- **Requirements:** R-SW-43, R-APPLY (an apply converges)
- **Severity:** high for a pair: removing IPv6 (for example an HE tunnel) from a pair's document fails the apply and leaves DHCP down

## What happens

The run before (failover F/G, run 814) applied a document with IPv6 (the HE tunnel); the soak applied one without. The new
`/etc/sysctl.d/90-dmz.conf` says `net.ipv6.conf.all.disable_ipv6 = 1` where the old one said 0, so `reload sysctl` removed every IPv6 address
from every interface (Loki, hosta 11:58:00: `Lost IPv6LL address` on ens19, ens20, ens21), the overlay's inner `fdb6:...::1` on `wgha0` included.
networkd puts the link-local addresses back where IPv6 is enabled again, but not a static address on a link whose `.network` file did not change.
The apply's overlay step waited 15 s for the address (`overlay wgha0 has no address fdb6:129a:c00e::1 within 15s`), then `restart kea` failed:
Kea's overlay drop-in waits 60 s for that address before it starts (report-14).

## Expected

An apply converges: the overlay has its inner address when the dhcp and ha components start (R-SW-43).

## Fix

`overlayAddressStep` (`internal/apply/overlay.go`) runs `networkctl reconfigure <overlay>` once when the address is still missing after 3 s,
and reports it (`reconfigured wgha0: its address ... was gone`); the bounded wait and its warning stay. Test:
TestOverlayAddress_RSW43_Report59_ReconfiguresALostAddress (fails on the old code).

## Related decisions

report-13, report-14 (the overlay address and Kea's drop-in).
