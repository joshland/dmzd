# report-122: rig-sa's irtt probes to the fake ISP get no handshake reply (harness)

**Status:** open, fix made 2026-12-12 (awaiting a rig-sa run)
**Found:** 2026-12-10, rig-sa runs 1443 and 1504 (phases W and R): `no irtt record`; with the probe's stderr kept (0d8c7583), every one says
`[OpenTimeout] no reply from server`
**Area:** rig harness (tests/rig/irttblocks.py, ispfix.py), not dmzd
**Requirements:** none of dmzd's; the irtt probes of docs/ci/TESTING.md
**Severity:** low: rig-sa's failover and fallback outages are not measured by irtt (the ping and flow checks of W and R still run and pass)

## What happens

cli1 (in its namespace `lan`, behind the shared-WAN pair) runs `irtt client` to 203.0.113.10:2112, the address of the fake ISP's namespace `isp`
on sa-isp, where the block starts `irtt server -b :2112` (unit rig-irtt-ns, PASS: running). The client's handshake gets no reply. On rig-1 the
same probes to cliw's main namespace pass (phase B, F, G: outages measured). Other traffic from cli1 to 203.0.113.10 passes in the same phases.

## Leading guesses

1. The server in the namespace answers from an address the pair's NAT does not match (irtt replies from the address it received on, so
   unlikely), or the namespace has no route back for UDP to the pair's WAN address.
2. ispfix.py's ingress guard drops something on the server side that TCP probes do not hit.
3. The probe starts before the namespace server is up (the server block and the probe block run on different nodes).

## Evidence wanted

On sa-isp during the probe: `ip netns exec isp ss -ulpn | grep 2112`, `ip netns exec isp tcpdump -ni any udp port 2112 -c 20`, and the
counters of `nft list table netdev isp`.

## Cause and fix (2026-12-12, run 1650)

Guess 1, in a form not listed: the server binds every address (`-b :2112`), so irtt leaves the reply's source to the kernel, which picks it
by the route back to the pair's WAN address: in the namespace `isp` that is the `ispm` link address (100.64.77.1), not the service address
203.0.113.10 on `lo` that the request went to. The pair's conntrack expects the reply from 203.0.113.10 and drops it; TCP is not affected
(a connected socket replies from its local address). On rig-1 cliw has one address, so the same probes work. Fix: every irtt server runs
with `--set-src-ip` (irtt v0.9.2: the reply's source is the address the request came to), tests/rig/irttflow.py `server_cmd`.
