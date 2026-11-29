# report-73: `ha add` in the field: the pairing failed, and the second box then held the LAN address and the WAN lease beside the standalone first node

- **Status:** fixed in 2.0.29 (rig proof pending; the KVM bed's V18 reproduces the failed pairing)
- **Found:** 2026-11-29, field (the owner's first `dmzctl ha add` on a live standalone box, 2.0.27, two Proxmox VMs)
- **Area:** CLI (`ha add`, `ha pair`), HA (link-local pairing)
- **Requirements:** R-CLI-79 (the pairing), R-CLI-80 (the bring-up order and the way back), R-SW-38 / Q-HA-20 (commit-then-reveal)
- **Severity:** high. The pairing failed, and the way back left both boxes holding the LAN gateway address and the same public WAN address until the
  second box's takeover window ran out (up to 20 minutes). Every client behind the box loses its gateway, and the uplink sees one address on two MACs.
  The admin could not recover cleanly by hand either (below).

## The owner's account (2026-11-29)

"pairing faield, dmz-1 took over and we ende up with duplicate ip addresses. All of th einternet stopped,a nd the provider blocked us for a while. it was
a terrbile outcome. I manually shutdown dmz-1, and them dmz-0 did not recover. We clearly need a significant alert if dhcp on wan fails when we have dhcp
configured for wan."

dmz-0 is the first node below and dmz-1 the second box. The outcome:

- The whole site lost the internet.
- The provider blocked the uplink for a while, after seeing the public address on two MACs.
- With the second box shut down by hand, the first node still did not recover its WAN.
- Nothing in dmzd said that the WAN had no lease. The WAN lease alert the owner asks for is raised as Q-ALERT-4.

## Names used here

The raw evidence (screen output, `ip monitor` on the second box, dmzctl's command journal of the first node) is kept locally by the owner and is not
committed: it holds field addresses. Here, the **first node** is the standalone box where `ha add` ran (it becomes the primary). The **second box** is
the fresh box it adds. LAN addresses are given by their last number:

- **L.5** is the standalone LAN address, which becomes the shared LAN gateway (VIP).
- **L.6** and **L.7** are the nodes' own LAN addresses in the pair documents.
- **L.34** is the second box's address before its takeover.
- **W** is the public WAN address.

The HA link is 192.168.255.1 (first node) and 192.168.255.2 (second box). Times are the first node's local time (UTC-8).

## What happened

1. **Two earlier tries** (23:37 and 23:42 the evening before): `ha add` ended with exit 1 about 20 s after `ip link set dev ens20 up`, before the last
   question. The output was not captured, so the cause is not known.
2. **08:04:52**, `ha add` with its plan accepted. The first node made the secrets, armed `dmz-ha-add-revert` (30 min), and applied the pair document
   (62 tasks, all ok). It passed "this node is active: LAN L.5, WAN lease on wan0, default route" at 08:05:42.
3. The second box received its document and secrets, and its `host takeover --rename-links --window 20` finished ("waiting for its confirm").
4. **08:06:11**, the pairing. `ha add` runs `systemctl stop dmz-ha-guard; dmzctl ha pair --yes --timeout 90; ...` on both nodes at once.
   - On the first node, `dmzctl ha pair` **ran for 47 ms and exited 0** (journal: op 55343, start 08:06:11.677, end 08:06:11.725).
   - The second box failed: `dmzctl: the peer committed but never revealed its key (is 'dmzctl ha pair' still running on it?)`.
   - `ha add` printed `STOPPED: the pairing failed: here <nil>, on the second box exit status 1`.
5. **08:07:42 to 08:07:49**, the first node reverted as R-CLI-80 says. It stopped the guard, keepalived and conntrackd, applied the standalone document,
   renamed wan0p back to wan0, flushed ha0's global addresses ("ha0 is no longer in the configuration"), ran `networkctl reconfigure wan0 lan0`, and
   stopped the dead-man. It printed "this node is standalone again. The second box rolls back by itself within its window".
6. **The second box kept going.** Its `ip monitor` and `ip -4 a` show:
   - keepalived added **L.5** to its lan0 (`proto 0x12`) and the LAN IPv6 gateway address (`nodad`);
   - it created the shared WAN macvlan `wan0@wan0p` with the pair's virtual MAC, took a DHCP lease for **W** (the same address the first node holds)
     and installed the default route via the ISP gateway;
   - it brought the HE tunnel up on W.

   Afterwards its neighbours 192.168.255.1 (the first node's HA address) and L.6 go to FAILED, because the first node removed both in its revert.
   At the owner's capture, the second box still held L.7, L.5 and W.
7. **The admin's recovery on the first node** (08:11 to 08:18):
   - `ha maintenance off` failed (exit 1);
   - `apply` succeeded, then the node rebooted;
   - `restore` with no argument failed;
   - `restore 20261129T074131Z-upgrade` failed once (exit 1, 1.7 s) and succeeded on a second try;
   - `rollback` failed;
   - `apply` failed (exit 1, 0.2 s), then `confirm` succeeded.

   The command journal records exit codes but not output, so why each one failed is not known.

## Expected

- `ha pair` on both nodes finds the peer, both print the same code, and `ha add` compares the codes (R-CLI-79).
- If anything fails after the first node's apply, nothing is left that holds the LAN gateway or the WAN twice. R-CLI-80's own reason for its finish order
  is "a confirmed secondary beside a primary that went back to standalone would raise the LAN address twice". An unconfirmed second box inside its
  takeover window does exactly the same, and here it did.

## Likely causes

### A. The pairing: the first node to finish stops sending before the peer has its reveal (to confirm)

`ll.Discover` (internal/ha/ll/discover.go) sends this node's reveal only once it holds the peer's commitment, and returns as soon as the peer's reveal has
opened the peer's commitment. A node whose peer is already running receives the commitment and the reveal in the same pump, so it returns **without
having sent its own reveal**.

`runPair` then starts `ll.Announce`, which sends one commit and one reveal at once and then one per interval. With `--yes`, though, `confirmPin` saves the
pin and returns within milliseconds, and the deferred `stop()` ends Announce. So the peer gets a single unacknowledged datagram with this node's reveal,
or none. Nothing waits until the peer has finished.

That fits the record. The first node exited 0 in 47 ms, which means it held the second box's reveal almost at once, so the second box had started first.
The second box then waited its 90 s for a reveal that never came. On the console path (no `--yes`) the admin's typing keeps Announce running for
seconds, which hides the race. Under `ha add` both sides use `--yes`. The bed's `ha add` scenarios pass, so this is a timing race. Field VMs on another
host's network may simply lose or reorder that one datagram.

### B. The way back leaves the unconfirmed second box running the pair

`adder.fail` reverts the first node and leaves the second box to its takeover window (R-CLI-80 as written). The second box is a fully applied secondary
with keepalived running. When the first node's revert stops keepalived and removes 192.168.255.1, the second box hears no adverts and becomes MASTER: it
takes the LAN VIP (L.5, still the standalone node's own address) and the shared WAN (W). That is a duplicate LAN gateway and a duplicate public address
for up to 20 minutes.

### C. Possibly earlier: both nodes MASTER before the pairing (unconfirmed)

In the second box's `ip monitor`, L.5 and the WAN lease appear **before** its neighbour 192.168.255.1 goes STALE, PROBE and FAILED. That neighbour was
kept fresh by the `ha add` session over the HA link until the first node's revert. If the order is right, the second box became MASTER while the first
node was still active, so keepalived's unicast adverts on ha0 did not reach it. `ip monitor` has no timestamps, so this needs a timed capture.

Also note that the first node's "active" check (`waitPrimary`) passes on L.5 being present, but on a converting standalone node L.5 is already there as
its own address. The check cannot tell whether keepalived holds it.

## Reproduction

Not yet reproduced. Next steps:

- **KVM bed:** run `ha add` with a delay injected so the second box's `ha pair` starts a few seconds before the first node's (cause A), and assert the
  pairing still succeeds.
- **KVM bed:** make the pairing fail on purpose after the second box's takeover, and assert that afterwards no node other than the first holds L.5 or the
  WAN lease (cause B).
- Capture `ip -ts monitor` on both nodes during the takeover-to-pairing stage (cause C).

## Where in the code

- internal/ctl/ha/pair.go `runPair` and `confirmPin`: with `--yes`, the return ends Announce at once.
- internal/ha/ll/discover.go `Discover` and `Announce`: the reveal is sent at most once after the return.
- internal/ctl/haadd/add.go `adder.pair`, `adder.fail` (the second box is left to its window) and `waitPrimary` (L.5 is present before and after).

## Fix and test (proposed)

1. **Pairing (A):** after Discover returns, keep announcing the commit and the reveal until the peer shows it has finished, or for a fixed grace period
   (for example 2 × the Discover interval plus a few seconds), even with `--yes`. Test: a fake transport where the peer starts first and the first
   reveal datagram is dropped; both sides must pair (R-SW-38).
2. **Way back (B):** on a failure after the second box's takeover, `ha add` first runs `dmzctl host rollback` on the second box over the session (or at
   least stops keepalived, dhcpcd-wan and the guard there), and only then reverts the first node. If the session is gone, it says plainly that the second
   box may hold the LAN address and the WAN until its window ends, and how to stop it at its console. This changes R-CLI-80's "whose takeover window rolls
   it back", so it needs the owner's word (Q-HA-37). Test: `TestBringUp_RCLI80_FailureRollsBackTheSecondBoxFirst`, plus a bed scenario.
3. **Active check (C):** `waitPrimary` checks keepalived's state (MASTER) as well as the addresses.
4. **Recovery:** find out why `restore`, `rollback` and `apply` failed after the reboot; the command journal could keep the first line of a failing
   command's error.

## Fixed (2.0.29)

- **A, the pairing:** `ha pair` sends its reveal as soon as it holds the peer's commitment and keeps announcing for at least 3 × interval + 2 s, however
  fast the confirm (R-SW-38; TestPair_RSW38_YesKeepsRevealingOverALossyLink, which fails on the old code).
- **B, the way back (Q-HA-37, C):** the second box is held in maintenance from `--receive` until it is confirmed (FAULT on a shared WAN), so it never takes
  the LAN address or the WAN before then; a failure after its takeover stops it and rolls it back over the session before the first node reverts
  (R-CLI-80; TestBringUp_RCLI80_FailureRollsBackTheSecondBoxFirst, TestBringUp_QHA37_SecondBoxHeldUntilConfirmed; bed V18: for a minute after the failed
  pairing only the first node held the LAN address and the WAN lease).
- **C, the active check:** `waitPrimary` also wants keepalived MASTER.
- **The alerts (Q-ALERT-4):** AL-WAN-2 (no WAN lease on the node that should hold it) and AL-NET-9 (an address another MAC answers for) (R-ALERT-10,
  R-ALERT-11; bed V19).
- **The journal (Q-HA-36):** on on both boxes during and after `ha add`, unless `--no-journal`.
- Still open: why `restore`, `rollback` and `apply` failed on the first node after the incident (item 4 of the proposed fixes).

## Related decisions

Q-HA-37 (the way back), Q-ALERT-4 (the WAN lease alert), Q-HA-36 (the journal on both boxes), Q-HA-32 (`ha add`), Q-CLI-13, Q-HA-20 (commit-then-reveal), Q-HA-10 (the compare step).
