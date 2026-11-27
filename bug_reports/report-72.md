# report-72: after a takeover that rolled back by itself (failed sshd check), the node had no default route

- **Status:** open (rig evidence only, confounded by the rig 1b bridge leak; not reproduced on the KVM bed)
- **Found:** 2026-11-27, rig 1b run 925 (rig-1b-provision, 2.0.19), case P2 on rig1b-hostb
- **Area:** CLI (host takeover, rollback, live restore)
- **Requirements:** R-CLI-52, R-CLI-54
- **Severity:** high if it is dmzd's. A remote box that loses its default route after a failed takeover is unreachable until someone is at the console. Here the runner lost CI and the job was lost; the rig's 35-minute safety net was the only way back.

## What happened (Loki, rig1b-hostb)

- **Before:** 10.77.5.181/24 on ens18, default via 10.77.5.1 on ens18 (static). Also a second default via 192.168.17.1 on ens19, a DHCP lease from rig 1's LAN: the bridge leak in docs/ci/RIG-NETWORK.md.
- **17:58:46:** `host takeover --internal-run --window 10 --auto-confirm --rename-links`. At 17:58:55, ens18 became wan0 and ens19 became lan0, and ens19's DHCP lease was lost.
- **18:00:55:** the run failed on the sshd check (P2 by design). It logged "the firewall and nftables.service are back", the rollback timer stopped, and the unit exited 1. There was no "addresses and routes restored" line from this rollback.
- **18:00:56:** P2.rolled-back, P2.names PASS; P2.reachable FAIL: addresses 10.77.5.181/24, **no default route**.
- **18:00:57:** a second rollback (from the job) logged "previous network management restored" and then "host rollback: previous addresses and routes restored" (the live restore's RC=0 line).
- **18:01:03:** P2.end.reachable FAIL: still no default route. The job lost CI and was failed at 18:11.

## Open questions

1. Why did the run's own rollback (18:00:55) not run or log the live restore?
2. What removed the default route that the live restore re-added at 18:00:57? Candidates: networkd, restored as "previous network management" just before, reconfiguring ens18 and dropping routes it did not create; or the two rollbacks racing.
3. Does the leaked second default (DHCP on ens19) matter? The live restore skips DHCP routes by design (report-44).

## Next

- KVM bed V17 (2026-11-27, 2.0.19): a static WAN, a `proto dhcp` default on the LAN NIC, sshd masked. The takeover rolled back by itself and the default
  route came back and stayed for 30 s, 2/0 in two runs: **not reproduced**. What the bed does not have: the provision flow's `--internal-run --rename-links
  --auto-confirm` start, the job's second `host rollback` racing the run's own, and a real DHCP client on the LAN NIC.
- Rerun rig 1b once its bridge is separate from rig 1's LAN.
