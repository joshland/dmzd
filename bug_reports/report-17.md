# report-17: Kea hands one address to two clients in a busy storm (multi-threaded allocation on one node)

- **Status:** open (upstream behaviour of the packaged Kea 3.2.1-git, not a dmzd defect so far; mitigation is an owner decision)
- **Found:** 2026-11-15, rig phase K, K2 (runs 398 to 414, both rigs): `K.K2.acked FAIL: duplicate addresses 1 to 3`
- **Area:** dhcp (Kea configuration, R-DHCP-3)
- **Requirements:** R-DHCP-3 (`multi-threading` 4 threads), R-DHCP-7 (hot-standby)
- **Severity:** medium: in a storm of 200 clients a second one to three of 2000 clients get an address that another client was ACKed too.

## What happens

K2's result names the clients that share an address and the server that ACKed each (run 414, rig-1): `storm00238/02:00:5a:00:00:ee@192.168.17.2` and `storm00246/02:00:5a:00:00:f6@192.168.17.2` hold `192.168.18.238`. **Both came from the same server, hosta (192.168.17.2)**, so it is not the pair answering twice. The pairs are close in time (adjacent or nearby clients):
289/290, 304/306, 318/320, 73/76, 238/246. Kea's own lease count is then lower than the number of clients (2015 leases for 2017 clients): it holds one lease for the address while two clients were ACKed. In the same runs Kea's receive queue also overflowed before the queue was raised (R-DHCP-3, `packet-queue-size` 1024, 1.37.6).

## Evidence that it is not the HA pair, and not fixed by one thread

Run 411 and 410 (`k.st: 1`, Kea single-threaded): 449 and 481 duplicates, and `K6.kea-ha`: both nodes `partner-down`, peer `unavailable`. Without multi-threading the HA hook cannot talk to its partner, both nodes answer, and every address is handed out twice. So single-threaded Kea is not an option while the HA hook is loaded.

## Expected

An address is leased to one client at a time (a REQUEST for an address another client holds is NAKed).

## Options (owner)

- Accept it: rare, only in a storm far above a normal site's rate; the client that loses simply has an address clash that the client's ARP probe (RFC 2131 4.4.1) detects and declines.
- A smaller thread pool (2) to narrow the race window; not proven.
- Report it upstream (Kea 3.2.1-git, `thread-pool-size 4`, memfile, HA hook, 200 clients/s); the packaged version is a git snapshot.

## Owner's view (2026-11-16) and a local experiment

Owner (2026-11-16), verbatim: "Kea failures on lease distribution seemsto be a real problem with kea particulary with the the dhcp helpers.  I have seen it elsewhere."
So this is treated as an upstream Kea defect: accept it in dmzd, say so in the documentation, and report it upstream with a reproduction.

**A local reproduction was tried and did not show it.** `tests/experiments/kea-dupes/run.sh THREADS COUNT RATE` (no root, no rig: unprivileged namespaces, real Kea 3.2.1, a dhcp-helper relay, a full
DISCOVER/OFFER/REQUEST/ACK storm client) leased 13,500 addresses across three runs (1500 at 150/s with 4 and with 1 thread, 6000 at 1500/s with 4 threads, 6000 at 3000/s with 8 threads) with **zero
duplicates** and no queue overflow. So plain multi-threaded Kea with a memfile and a relay is not enough. **The HA hook was then added** (`tests/experiments/kea-dupes/ha.sh COUNT RATE`: two Keas with `libdhcp_ha.so` in
hot-standby, `libdhcp_lease_cmds.so`, one L2, a dhcp-helper relay that names both): 3000 clients at 300/s all leased and **0 duplicates**; 9000 at 900/s: 7674 completed, the rest lost to overload
(no NAK), **0 duplicates**. What the rig has and these runs do not: real NICs and VMs with real timing, a persistent lease file with LFC, dmzd's `kea-leaselink` hook, reservations and the hook's
`max-unacked-clients`, and the full rendered configuration. Next step for an upstream report: the same harness with the rendered config and the leaselink hook; if the duplicates still do not
appear off the rig, the report to Kea says so honestly (a timing-dependent allocation race seen on virtual NICs) and attaches the rig evidence. Until then: accepted as a rare storm-only effect.

## Related decisions

None yet. Reproduction: `phases: K` on either rig; the evidence is in K2.acked's text.
