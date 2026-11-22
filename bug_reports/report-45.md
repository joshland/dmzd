# report-45: the rollback script can stall in the service restore before it puts the addresses and routes back (rig 1b run 760)

- **Status:** fixed in 1.40.81 (local KVM proof: tests/vm/flow.py V11; rig proof pending)
- **Found:** 2026-11-22, rig-1b-provision run 760 on hostb-2 (1.40.80), P2 (the failure path). Loki: the rollback renamed the NICs back and restored
  network management at 18:47:59; the script's next log lines ("the suppressed services are restored", "the firewall ... back", "previous addresses
  and routes restored") never came, and the node went silent (it answers ping). Its own safety net at 19:21 runs the same script and did not bring it
  back either. The node needs its console again.
- **Area:** cli (takeover rollback)
- **Requirements:** R-CLI-52 F2, R-CLI-64, R-CLI-68
- **Severity:** critical: a node whose address or default route depends on the live restore (report-44: rig 1b) is cut off for good

## What happens

The rollback script ran: network manager back, suppressed services back (`systemctl start UNIT`, which waits for the unit to finish starting), the
firewall, the status, and **last** the saved addresses and routes. A restored unit whose start does not finish (a oneshot that waits for something the
missing network cannot give, such as a clock sync, or a unit that hangs) stops the script before the address restore. The run-760 culprit is not
proven (the node's journal is out of reach); the class is reproduced.

## Expected

The way back to the network does not wait for any service.

## Reproduction

`python3 tests/vm/flow.py V11` (a drop-in makes timesyncd's next start hang; static WAN with a SLAAC address; sshd masked): on 1.40.80 the takeover is
still `running` after 900 s and the script never reaches its end.

## Fix and test

The address and route restore follows the network manager directly; the suppressed services, the firewall and the status come after it, and the
script exits with the restore's status. Restored units are started with `systemctl start --no-block`. TestRollbackScript_RCLI52_WholeScriptRunsEveryStageInOrder
(the new order), TestTakeover_RCLI68_SuppressesBeforeTheApplyAndRecords; V11 passes on 1.40.81 (rolled back in 131 s, every stage logged).

## Related decisions

report-44 (the same runs), Q-CLI-18.
