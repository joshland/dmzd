# report-106: a takeover rollback says "verified" and the default route is gone a moment later

- **Status:** open. 2.1.26 (the verification looks a second time after 3 s; R-CLI-52 F2) did not cure it on rig 1b (run 1302); the cause is not yet known
- **Found:** 2026-12-06, rig 1b run 1299 (rig-1b-takeover on 2.1.25), checks `T1.rollback` and `T2.rollback`
- **Area:** `dmzctl host rollback` and the failed-step rollback of `dmzctl host takeover` (internal/ctl/host/restore.go `finishRollback`)
- **Requirements:** R-CLI-52 (F2), R-CLI-53
- **Severity:** high for a box that rolls back: the command reports success while the box has no default route; if networkd does not put one back the box is cut off

## What happens

The rollback script (R-CLI-52) puts the network manager back, then the saved addresses and routes (`ip route replace default ...`), then the services and the
firewall. On a box where systemd-networkd ran before the takeover (`WAS_NETWORKD=1`, rig 1b) the network manager step is `networkctl reload`, which returns before
networkd has reconfigured the links. `finishRollback` then checks the snapshot once, finds the default route, and prints `verified: the default route and 2 static
address(es) ... are in place`.

Rig evidence (run 1299, rig1b-hosta journal in Loki, 10:23:59 to 10:24:02 UTC):

- 10:23:59 `ens18: Reconfiguring with /etc/systemd/network/10-rig-ens18.network.` in the same second as `host rollback: previous addresses and routes restored`;
- 10:24:01 `ens18: Gained IPv6LL` (networkd still configuring the link);
- 10:24:02 the rollback prints `verified: the default route ...`; the harness looks right after it: `default: []` (the snapshot had `10.77.5.1 dev ens18`), and the
  CI server is unreachable (`curl: (7) Failed to connect`).

Run 1293 (2.1.24) passed the same moment with the default route present: the gap is a race with networkd, not every time.

## Expected

"verified" only when the way back is in place and stays there once the network manager has finished.

## Fix and test

`finishRollback` looks a second time, after `settleWait` (3 s), when the first look found everything; what is missing then goes the existing way (the live
restore once more, then the loud block). TestRollbackNow_RCLI52_LooksAgainAfterTheNetworkManagerSettles: the default route is present at the first look and gone at
the second; the live restore must run and the result must name the route. It fails on 2.1.25. The rig check is the next rig-1b-takeover run.

## 2.1.26 on rig 1b (run 1302)

Both rollbacks failed the same way. The second look passed, and the harness found no default route right after it. After the T2 rollback and the
harness's own restore the default was still missing 40 s later (`T2.end.reachable`: `default: []`, CI unreachable). The job log was lost after T1,
because the runner could not reach CI. The node came back through the rig's netheal service (`ip route add default`), not through dmzd.

## Not reproduced on the local bed

Same shape on the bed (2026-12-06, an ad-hoc script on guest v3): a networkd box with a static `Address=` and `Gateway=` on eth0 (as rig 1b's
`10-rig-ens18.network`, without its `[Link] MTUBytes=` and `IPv6AcceptRA=no`). `host takeover --window 5`, then `host rollback`, with the default
route sampled every 0.2 s for 70 s. The route stayed: networkd's reconfigure left the rollback's `default via 10.0.2.2 dev eth0` (proto boot) in place.
So something on rig 1b removes it that the bed does not have. Candidates: the `[Link] MTUBytes=1500` of the rig's file and `.link` (a link bounce
drops the route), the ens19 lease from rig 1's segment, or the second takeover starting while networkd is still reconfiguring.

## Next

tests/rig/takeover_flow.py now records `ip -ts monitor route address link` from each rollback until 20 s after its check, and logs the WAN and
default-route events to the job log and the journal (tag `rig-route-watch`, so Loki keeps them when the job log is lost). The next rig-1b-takeover
run names what removes the route. The fix follows from that.

## Related

report-44 (the rollback lost rig 1b's default gateway, a static address next to SLAAC), report-45 (the order of the script).
