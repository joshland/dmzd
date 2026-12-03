# Q-RIG-3 evidence (archived 2026-12-03)

The full text of decision record Q-RIG-3 as it stood when the owner closed it (2026-11-13): the rig phases V and W of 2026-10-28, runs 124 to 144. Kept as history; the record is now short ([../decision/Q-RIG-3.md](../decision/Q-RIG-3.md)) and the open part of the W half is entry I-1 of docs/ci/INTERMITTENT.md.

---

---
id: Q-RIG-3
title: "Rig phases V and W fail with dmzd: what is wrong with the rig's VLAN path, and what clears hostb's conntrack entries?"
status: decided
raised: 2026-10-28
decided: 2026-11-13
decider: owner
blocks: [T13 (dmzd docs/dev/PLAN.md): milestone 1, parity]
spec: [formula:docs/ci/TEST-PLAN.md, formula:docs/spec/10-ha.md, formula:docs/spec/11-shared-wan.md]
related: [Q-RIG-1, Q-RIG-2, Q-PAR-1, Q-LEASE-3]
superseded_by:
---

# Q-RIG-3: Rig phases V and W fail with dmzd: what is wrong with the rig's VLAN path, and what clears hostb's conntrack entries?

## Question

Parity (dmzd Q-CORE-1, T13) needs the rig phases A B C D V W green with `impl=dmzd`. On 2026-10-28 dmzd 1.3.0 and 1.3.1 ran the suite on the shared runners (rig runs 124 to 144). A, B, C and D are green. Two phases are not:

1. **V (VLAN, IPv6, counters)** fails 20 checks and 4 errors, and the formula's own Ansible apply fails the same 20 and 4 (run 129). The rig's VLAN path drops tagged frames. **Does the owner want to check the Proxmox side (bridge VLAN settings of the cli1 and hosta `ens19` NICs), and until it is fixed, is V excluded from the parity gate?**
2. **W (shared-WAN HA, scenario SW12)** fails intermittently with dmzd: hostb's barrier reply is dropped by its own firewall because its conntrack entry for the flow has been deleted by some userspace process. **Which process, and does it come from dmzd? May parity go ahead with W intermittent, or must W be green (and how often) first?**

Neither is a decision about behaviour yet; both need the owner's access (the hypervisor) or the owner's gate (what "green" means for parity).

## Context

### What ran

- Runner and harness: the formula's `rig-suite.yml` with `impl=dmzd` and `dmzd_ref=master` (Q-RIG-2, option A). The coordinator job on cliw clones the dmzd repository with the organization secret `DMZD_CLONE_TOKEN`, builds all seven binaries, and every node installs them to `/usr/bin`. Variables `DMZD_REPO` and `DMZD_GO_VERSION` are optional.
- Builds: `1.3.0+ce3224dff9e8` (runs 125 to 129), `1.3.1+7d82d8c8288c` from run 130 on. 1.3.1 follows the reference pin `beb4157`/Q-V6-2 (the HA 6in4 update timer's plan state is null); that fixed `B.V6.C2` ("second apply changed=1").
- Evidence is in the job logs of those runs, fetched with `tests/rig/ci_logs.py`. The harness gained diagnostics in the formula commits `bcb3208`, `beb4157`, `94cb2f4`, `7648b77`, `8ddc971`, `2921ced`, `a7f36cf`, `7f98946`, `715a6a1`, `a95ac1b`, `6fdac2a`, `af210d0` (all `[skip ci]`, all in `tests/rig/`).

### Results by phase

| Phase | dmzd | Formula (control) |
|---|---|---|
| A, C, D | green (run 125) | green earlier |
| B | green (run 136); earlier failures were fixed or were test timing (below) | green (run 114) |
| V | 20 FAIL, 4 ERROR (runs 125 to 128, identical each time) | **the same 20 FAIL, 4 ERROR (run 129)**; green on 2026-10-26 (run 114, apart from two DNS lookups and the V13 threshold) |
| W | intermittent (table below) | green (runs 132, 142; earlier runs 113 and 114) |

### V: what fails

Failing checks, all in phase V, in the same set in every run:

- `V13`, `V13.br`, `V13.back`, `V13.v20.zones`, `V13.v30.zones`: `v20 counted rx 0 / tx 0 packets` on hosta.
- `clients.exception`, `clients-br.exception`, `clients-back.exception`, `clients-zones.exception`: cli1's DHCP over VLAN 20 gets no reply (`NoReply: no reply for 02:00:00:cc:00:01 within 4s`).
- `SP.v4.control`, `SP.v4.dropped`, `SP.v6.control`, `SP.v6.dropped`, `Z4.counter.zones`: antispoof and zone counters read 0 because no forged or client packet arrives.
- `S1.v6`, `S2.v6`, `S3.v6`, `S4.v6`: no SLAAC address or default route, NDP, DNS and routed ping fail on cli1.
- `T3.ra.6in4`, `T3.curl.6in4`, `T3.mss.6in4`, `T4.out.6in4`, `T4.pinhole.6in4`, `S5.pinhole.v6`: the 6in4 and IPv6 pinhole checks that depend on cli1 reaching hosta.

### V: the evidence

- hosta's `v20` exists, is UP, carries `10.20.0.1/24`, and Kea listens on it (a raw socket on `v20` and UDP 67 on `10.20.0.1`). The rendered files for the exact V config are byte-identical from the formula's Python and from dmzd (`pyref render` against `dmzd render`, checked for the V config and the B HA config).
- Parent link `ens19` on hosta: `virtio_net`, `mtu 9100`, `rx-vlan-filter: on [fixed]`, 689,778 received packets and 15.9 GB over the run, so it works untagged (phase A passes).
- cli1's own capture inside its client namespace (run 128, `--- client wire`): cli1 sends frames **tagged** `ethertype 802.1Q ... vlan 20` (router solicitation, MLD reports) and the untagged ones.
- hosta's capture on `ens19` for the same seconds (run 128, `--- wire during the client`): only the **untagged** frames from cli1's MAC arrive. No frame tagged `vlan 20` appears.
- So frames tagged 20 are lost between the two NICs. The formula passed this phase on 2026-10-26, so something outside the repositories changed since: the owner moved the runners to the organization and added the management NICs (Q-RIG-1).

That last step is an inference. Nothing in the logs shows what changed on the hypervisor.

### V: the control run

Run 129 dispatched `rig-suite.yml` with `impl=formula` and `phases: V` on the same rig. Its log has the Ansible tasks (`TASK [dmz : ...]`) and no `dmzd_build`. It fails `V13`, `S1.v6` and the other 18 checks and 4 errors above.

### W: what fails

In scenario SW12 (the soft pivot, then the pivot back) every node meets the others at a barrier on a small coordinator service on cliw (`tests/rig/coord.py`, TCP 7788). Between `sw11-settle` and `sw12-soft`, the barrier `sw12-fixture` never completes for hostb:

1. hostb connects to cliw and sends its barrier request (133 bytes). cliw's kernel acknowledges it.
2. cliw's coordinator replies about a second later (a 25-byte reply, `{"ok": true, "dead": []}`), with source port 7788.
3. hostb's firewall logs and drops the reply with `drop_log`: the kernel log shows `SRC=10.77.5.165 DST=10.77.5.161 ... SPT=7788 DPT=50872`. The input chain has `iifname "ens18" jump drop_log` ("the shared WAN's underlay is not a zone"), reached because the packet is not `ct state established`.
4. `conntrack -L` on hostb lists the other flows to `10.77.5.165:7788` but **not** this connection (source port 50872): the entry is gone. `nf_conntrack_tcp_loose` is 1, so a mid-stream packet creates a new entry in state NEW, which the chain does not accept.
5. hostb's client times out after 315 s (`TimeoutError`). The other nodes wait 300 s for hostb at the next barrier (`barrier timed out, missing ['hostb']`). hostb's checks run 5 minutes late, so `SW12.soft.pivot` finds no `dmz-ha pivot dir=` lines in its window, although the journal has `dmz-ha pivot dir=active ... ms=1624 ... lease=copied garp=4`.

Four jobs fail in a failing run (`w-hosta`, `w-hostb`, `w-cli1`, `w-cliw`), always with the same five lines:

```
W.sync.sw12-fixture ERROR [hostb] coordinator: TimeoutError: timed out
W.sync.sw12-soft    ERROR [hosta] coordinator: TimeoutError: timed out
W.sync.sw12-soft    ERROR [cli1]  barrier timed out, missing ['hostb']
W.sync.sw12-soft    ERROR [cliw]  barrier timed out, missing ['hostb']
W.SW12.soft.pivot   FAIL  [hostb] journal lines `dmz-ha pivot dir=`: 0
```

### W: every run

dmzd (the table covers runs that ran phase W; B+W runs 125, 130, 131 and 135 are included):

| Run | Build | W result |
|---|---|---|
| 125 | 1.3.0 | fail (sw12 barrier) |
| 130, 131 | 1.3.1 | fail (sw12 barrier) |
| 135, 137, 138 | 1.3.1 | fail (sw12 barrier); 135 also `SW12.soft.garp-isp` 3 of 4 |
| 139 | 1.3.1 | pass (321 PASS), first run with a conntrack event listener and `nft monitor` |
| 140 | 1.3.1 | **fail** (sw12 barrier), with the listeners; the conntrack dump below |
| 141 | 1.3.1 | barrier passed; `SW12.back.garp-isp` 3 of 4 |
| 143, 144 | 1.3.1 | pass (321 PASS), with the process poller added |

So before any conntrack listener ran, dmzd failed W in 6 of 6 runs; afterwards it passed the barrier in 4 of 5 runs (139, 141, 143, 144 passed it, 140 failed). The formula passed W in runs 132 and 142.

### W: the conntrack evidence (run 140)

`conntrack -E` on hostb for destination port 7788, with timestamps:

- 09:24:43.867 and 09:24:43.902: hostb's own two barrier connections are created (`NEW`), go `ESTABLISHED`, and the first is closed. This is the `sw11-settle` barrier and the `sw12-fixture` barrier.
- About 09:24:44.0 (0.1 s later): the listener reports `WARNING: We have hit ENOBUFS! We are losing events`, followed by a burst of `[DESTROY]` events flagged `[USERSPACE]`, for old `TIME_WAIT` flows from `10.77.5.161` to the coordinator. 316 events in all. `[USERSPACE]` means a userspace process asked the kernel to delete the entries. It does not say which process.
- 09:24:53: hosta's keepalived sends a priority-0 advertisement (soft pivot trigger), hostb enters MASTER.
- 09:24:54.06: a burst of `[NEW] ... [USERSPACE]` events with long timeouts (`ESTABLISHED 424840`), flows of hostb and hosta to the coordinator: `conntrackd -c` committing the external cache, as `notify.sh MASTER` does.

In the passing runs (141, 142, 143, 144) the same listener shows only 3 to 13 ordinary `TIME_WAIT` destroys at that point, never a burst.

### W: what the checks ruled out

- **Rendering.** The shared-WAN firewall, `notify.sh`, `wan.sh` and the dhcpcd hook for the rig's HA config are byte-identical between the formula and dmzd (golden parity, and a differential render of the rig config).
- **The guard.** The Go guard (`internal/ha/guard.go`) calls `conntrackd -n` in `syncStart` exactly as `dmz/haguard.py` does; neither runs a conntrack flush.
- **dmzd's apply.** Its only conntrack operation is `conntrack -D -q "$old"` in the dhcpcd hook, which runs only when the WAN address changes (it did not).
- **The network between the nodes.** hostb's later connections to the coordinator work; `tcpdump` on hostb shows cliw's replies arriving; the only drop is the one in hostb's own input chain.
- **A coordinator fault.** The coordinator code is the same in both implementations and passes with the formula.

### W: what is not known

1. **Which process deletes the entries.** My process poller was swamped by its own `ps` calls in the run that mattered; later runs did not fail. The candidates are:
   - `conntrackd` on hostb, handling the resync after the HA link came back in SW11 (strongest guess: it created the `[USERSPACE]` entries it later removed);
   - `conntrackd -t` from `notify.sh` on a BACKUP or FAULT transition (it only shortens timers, so a delete is less likely);
   - something in the test harness on hostb (not excluded).
2. **Whether dmzd causes it.** The formula passed 2 of 2 W runs (and earlier runs), dmzd failed the sw12 barrier in 7 of 11 W runs (and run 141 failed on the garp count), but the sample is small and the captures change timing.
3. **The `SW12.*.garp-isp` count** (3 gratuitous ARPs where 4 are expected, runs 135 and 141) may have the same cause or may be pivot timing in the guard; hostb's journal in 135 shows `arping -U -I wan0 100.64.77.10 failed` right after dhcpcd leased the address.

### W: the race hypothesis

A race fits the facts better than a fixed defect:

- The failure is intermittent and its rate dropped from 6 of 6 to 1 of 5 once the conntrack listener and the capture tooling (one second of delay plus load) were added.
- dmzd is much faster than the Ansible role: the first apply on hosta took about 7 s against about 4 minutes, and a `dmzctl addr add` took 4 s against 132 s. The guard and `notify.sh` are the same logic, so a race between the guard's sync gating, `conntrackd` and the next test step has less slack with dmzd.
- The deletion happens before the failover trigger, shortly after the `sw11-settle` barrier, in a window where hostb has just rejoined the HA pair after the link cut (SW11).

The same fast-apply effect already showed once in phase B: `B.vip-extra.ping` pinged 0.4 s after a keepalived restart, which the 132 s Ansible apply never allowed. That was a test timing assumption, now fixed in the harness (`vip-extra.held`, commit `8ddc971`); it is not a dmzd defect.

Not proven: the apply that makes dmzd faster happens long before the sw12 barrier, so the race must sit in something else that is faster or ordered differently in the Go guard (poll interval, sync gate) than in the Python one. That comparison has not been made.

## Options

For V:

- **V1 Owner checks the hypervisor.** The VLAN tags for the cli1 and hosta `ens19` NICs (and any change since 2026-10-26); then re-run V with both implementations.
- **V2 Exclude V from the parity gate until V1 is done.** It fails with the formula too, so it says nothing about dmzd.
- **V3 Keep V in the gate.** Parity then waits for the rig fix.

For W:

- **W1 Find the deleter.** Trace the kernel's conntrack-delete function with the caller's name (a kprobe through tracefs, no new packages), alongside the existing capture; run W until it fails. About 50 minutes a run.
- **W2 Measure first.** Run W with only passive capture a number of times (say 5) with each implementation, to get real failure rates.
- **W3 Test the race.** Add a deliberate delay to dmzd's guard sync step (or remove one) and see if the rate changes; compare the guard's timing with `haguard.py`.
- **W4 Make the harness tolerant.** Reconnect barrier calls that get no reply for a short time. It hides the symptom in the rig; it does not answer whether dmzd loses conntrack state during a pivot, so it is only an addition.
- **W5 Gate.** Either W must be green on N consecutive runs before parity, or intermittent W is recorded as a known issue and parity is called with it.

## Recommendation

- **V:** V1 and V2. V is not a dmzd result, so it should not block anything dmzd does, but the formula's own suite is blind in V until the path is fixed.
- **W:** W2 and W1 together (a few passive runs, then the kprobe run), then W3 if the deleter is `conntrackd`. W4 is not a substitute.
- **Gate:** parity is declared when A B C D and W are green on 3 consecutive runs with each implementation, and V is green with the formula once the rig is fixed. Until then, T13 stays open in dmzd's `docs/dev/PLAN.md`.

## Decision

Not decided.

## Actions

- [ ] Owner: check the Proxmox VLAN path for the cli1 and hosta `ens19` NICs (V1); say when it is done.
- [ ] Re-run V with `impl=formula` and with `impl=dmzd` after V1.
- [ ] Add the kprobe on the conntrack delete to the harness and run W until it fails (W1).
- [ ] Run W with passive capture only, 5 runs per implementation (W2).
- [ ] Compare the Go and Python guards' timing at the sync gate; decide on W3.
- [ ] Owner: choose the gate for parity (W5, V2 or V3).
- [ ] Record the decision here and in dmzd `docs/dev/PLAN.md` T13.

## Owner note, 2026-11-13

On the conntrack half (W): "log the conntrack problem in an intermittent log - we treat it as 'fixed' until we see it again." It is entry I-1 in [docs/ci/INTERMITTENT.md](../ci/INTERMITTENT.md). On the VLAN half (V): phase V passed in run 247 (147 PASS, 0 FAIL); the record stays open until the owner closes that half.

Closed 2026-11-13. Owner: "1. yes, close q-rig-3". V: run 247 passed. W: logged as I-1, treated as fixed until seen again.
