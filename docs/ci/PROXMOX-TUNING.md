# Proxmox and node-shape tuning: the plan and the process

Every dmzd node today, rig and field, is a Proxmox VM. This campaign measures which hypervisor settings and which guest shape (vCPUs, NIC queues,
interrupt placement) move dmzd's forwarding numbers, and ends in two operator guides written from that evidence:

| Output | Content | Written when |
|---|---|---|
| `docs/install/PROXMOX.md` | the Proxmox host and VM settings for a dmzd node: CPU type, vNIC multiqueue, the Proxmox firewall on the node's vNICs, pinning, power, host irqbalance | after stage C, every line citing a run |
| `docs/install/NODE-SHAPE.md` | how big a dmzd node should be for a given load: vCPUs, memory, NIC queues, irqbalance or fixed affinity in the guest | after stage D |

Nothing goes into either guide without a run behind it. Common advice that the rig did not confirm goes in as "not measured", or is left out.

## What is known already

- **Tuning campaign 1** ([perf-results/campaign-1.md](perf-results/campaign-1.md), runs 114 to 119): the sysctl families (backlog, conntrack, buffers)
  made no difference beyond noise. Going from one NIC queue per vCPU down to **one queue** cost 16.5 % of throughput and raised retransmits by 7 %. So the
  queue and interrupt path matters and the sysctls do not.
- The firewalls are the limit: hosta and hostc at about 78 % busy, against 36 % on the clients. The number of retransmits (about 220,000 per run)
  has not been explained.
- Runs 90 and 114 differ by 33 % in throughput with no dmzd change on the path. Nothing in the logs recorded the hypervisor's state, so the cause
  is unknown. Stage A exists so that the next shift like that can be explained.
- `dmzctl diag` already collects the guest's interrupt affinity, RPS/XPS masks and whether irqbalance is running (`internal/ctl/diag/diag.go`). dmzd
  itself sets only the queue count (`performance.queues`, `ethtool -L`). Neither affinity nor irqbalance is a dmzd requirement today: if the guide ends
  up wanting dmzd to manage them, that is a decision record first (CLAUDE.md: no behaviour without a requirement).

## The tools

| Tool | Where it runs | What it records |
|---|---|---|
| `tools/pve-inventory.sh` | the Proxmox host, as root, by the owner | read-only: pveversion, CPU and NUMA, governor and C-states, KSM/THP/ZFS ARC, host irqbalance and every IRQ's affinity, physical NICs (driver, queues, rings, offloads, NUMA node, PCIe link), bridges (VLAN filtering, multicast snooping, netfilter), the Proxmox firewall state, every VM's `qm config` and its QEMU and vhost threads with their CPUs. `--sample SECS` adds raw start and end counters (CPU, interrupts, softirqs, softnet, per-thread CPU time) for a load window |
| `tests/rig/nodeshape.py` (in phases P and Q) | every rig node, inside the guest | the line `<P\|Q>.shape.<node>`: vCPUs, CPU model, clocksource, NUMA, irqbalance, and per NIC the driver, queues, RPS/XPS and each queue interrupt's affinity. The line `<P\|Q>.percpu.<node>`, over the load window: busy/softirq/**steal** % and NET_RX per second per CPU, the softirq imbalance (hottest CPU over the mean), softnet drops and squeezes, and each queue interrupt's rate and the CPU that served it |

Steal time is the hypervisor's side of the picture as the guest sees it: CPU time the guest wanted while the host ran something else. Steal
above a few percent on a firewall means the host is oversubscribed, or the guest's vCPUs share cores with other busy guests.

The inventory tarball holds the host's addresses, MACs and VM names, so it is private. It goes to `samples/pve/` (git-ignored). Only the shape table
derived from it (CPU model, core counts, settings; the hosts named `pve-1`, `pve-2`, ...) goes into `perf-results/hosts.md`.

## The stages

Each run follows the rule of [PERFORMANCE_TEST.md](PERFORMANCE_TEST.md): **one change per run**. A change counts when it moves the six-flow
aggregate by more than the noise floor (the larger of 5 % and the T0/T1 spread) without making retransmits or CPU worse. Every run gets a
`perf-results/run-N.md`, with a `## Host` section that names the host-side state (from the inventory) and a `## Shape` section with the shape and
per-CPU lines. Runs are compared with `tools/perf_compare.py`.

### A. Host inventory (owner, once per host, then after every host change)

On every Proxmox host that carries a rig node (rig 1, rig 1b, rig 2 and rig SA hosts, see [RIG-NETWORK.md](RIG-NETWORK.md)):

    scp tools/pve-inventory.sh root@<pve-host>:/root/
    ssh root@<pve-host> /root/pve-inventory.sh             # writes /root/dmzd-pve-<host>-<time>.tar.gz
    scp root@<pve-host>:/root/dmzd-pve-*.tar.gz samples/pve/

From these, `perf-results/hosts.md` gets one row per host and one row per DUT VM: CPU type, cores/sockets/NUMA, vNIC model and `queues=`,
`firewall=` on each vNIC, `affinity`, balloon, the bridge, and the host's governor, irqbalance, KSM and SMT.

### B. Baseline as it is (two runs, T0 and T1)

Runs 114 and 115 are too old to compare with (the rig, the kernels and dmzd have all changed since then). Two fresh runs, with nothing changed:

    DMZ_CI_REPO=Firewallers/dmzd python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q"

Both runs record the shape and per-CPU lines. While one of them is running, the owner runs `pve-inventory.sh --sample 420` on the hosts of hosta, hostc and sa-a,
started within a minute of the flows starting (the assistant says when the `p-flows` block starts). That gives the host's view of the same seven
minutes: which host CPUs the vCPU and vhost threads ran on, and how busy they were.

**Read from B:** whether the guests show steal, whether one CPU takes the NET_RX work (imbalance near the vCPU count), whether irqbalance is on in the
guest, whether each vNIC actually has as many queues as vCPUs (`q=N/N`), and whether the host's vhost threads share cores with the vCPUs.

### C. Host settings (owner changes Proxmox, one per run)

Ordered by the gain expected and how cheap the change is to undo. A row runs only where B shows that the setting is not already in place.

| Run | Change (in Proxmox) | Why it might matter | Undo |
|---|---|---|---|
| C1 | vNIC multiqueue `queues=<vCPUs>` on every DUT NIC | without it the guest has one queue, however many `ethtool -L` asks for; campaign 1 says queues matter | `queues=` empty |
| C2 | `firewall=0` on the DUT's vNICs (the Proxmox firewall off for that NIC) | with `firewall=1` every packet passes through an extra `fwbr` bridge and the host's iptables, before dmzd's own firewall | `firewall=1` |
| C3 | CPU type `host` (or the newest the cluster allows) instead of a generic model | AES-NI and AVX for WireGuard's crypto; the mesh traffic is all WireGuard | the previous type |
| C4 | vCPU `affinity` on dedicated physical cores, on the NIC's NUMA node, no SMT siblings shared with another busy VM | steal, cache misses and cross-node memory | `affinity` empty |
| C5 | host governor `performance` (and C-states limited) on the pinned cores | wake-up latency per interrupt | the previous governor |
| C6 | host irqbalance with the pinned cores banned (`IRQBALANCE_BANNED_CPULIST`), physical NIC queues on cores near them | host interrupts landing on the firewall's cores | the previous file |
| C7 | NUMA on in the VM (multi-socket hosts only) | memory locality | `numa: 0` |

Not in the matrix unless B points at it: hugepages, `vhost` off (it is on by default and should stay), PCI passthrough or SR-IOV (a different
deployment, its own campaign), host sysctls.

### D. Guest settings and node shape

| Run | Change | Who | Why |
|---|---|---|---|
| D1 | irqbalance in the guest: off if B found it on (or on, if off) | harness, `irq: balance-off` / `irq: balance-on` (`tests/rig/irqtune.py`) | whether it undoes virtio's one-queue-per-CPU spread |
| D2 | fixed affinity: queue *i* (rx and tx) on CPU *i*, XPS to match | harness, `irq: pin` | virtio's own spread, made explicit and checked |
| D3 | RPS on (all CPUs) with multiqueue | harness, `irq: rps` | whether it adds anything over the queue spread, or only costs CPU |
| D4 | vCPUs 2 / 4 / 8 on the DUTs (queues follow, `performance.queues`) | owner (Proxmox), one count per run | the shape curve: throughput and CPU per vCPU, for NODE-SHAPE.md |
| D5 | memory: the smallest size that holds the conntrack table of the load without swap | owner | the memory line of the shape guide |

D4 is the expensive one (three runs, each needing a VM change on five DUTs). It runs last, with the winning settings of C and D1 to D3 in place.

### E. The guides

Write `docs/install/PROXMOX.md` and `docs/install/NODE-SHAPE.md`, add their rows to `docs/README.md`, and note the result in
[PERFORMANCE_TEST.md](PERFORMANCE_TEST.md). If the winning guest settings are ones dmzd should apply itself (irqbalance, affinity, RPS), raise the decision
record then, with the runs as its evidence.

## Boot stalls (owner, 2026-11-28)

**What was seen.** Phase Z on rig SA, run 974 (2.0.26): sa-b took 33.4 s from userspace start to systemd-networkd's start, then 1.3 s to network-online.
From sa-b's journal (Loki, 19:14:10 to 19:14:36):

| Window | Cost | What |
|---|---|---|
| 19:14:10 to :13 | 3 s | `systemd-nsresourced` starting (a guest matter, not the host's) |
| 19:14:15 to :25 | **10 s** | **the whole guest stalls.** journald: "Time spent on flushing ... is 5.388418s for 1301 entries"; every unit that was starting finishes at 19:14:25 together; the kernel logs `clocksource: Watchdog remote CPU 1 read timed out` |
| 19:14:25 to :33 | 8 s | `ldconfig.service`, the first boot after a package change (the rig installs dmzd before every phase; the harness will run it after the install) |

A 5 s fsync of 1301 journal entries and a vCPU that the watchdog could not reach both point at the host, not the guest. The watchdog message means a
vCPU was not running at all for a while. The likely causes are storage latency on the VM disk's backing store, or a host CPU busy enough that the vCPU
was not scheduled. sa-a rebooted two minutes later and the rig 1 runs were on other hosts' VMs at the time. This is an inference from the guest's
side; the host has not been looked at yet.

**What to check on the host of sa-a and sa-b, in this order.**

1. **Inventory first** (stage A, `tools/pve-inventory.sh`, which now also collects the storage configuration, ZFS and LVM detail, the disks, and the
   host's CPU and IO pressure). Run it once at rest, and once with `--sample 240` started just before a rig SA phase Z run, so the sample covers a
   reboot of both nodes. Copy the tarballs to `samples/pve/`.
2. **The VM disk line** (`qm config <vmid> | grep -E '^(scsi|virtio|sata)[0-9]|scsihw'`). For a node whose boot should not stall:
   - `scsihw: virtio-scsi-single` with `iothread=1` on the disk, so the disk's IO has its own thread instead of sharing QEMU's main loop.
   - `aio=io_uring` (or `native` with `cache=none`), not `threads`.
   - `cache=none`, the Proxmox default, which is safe. `writeback` hides latency but loses writes on a host crash; acceptable on a test rig, not in
     the field guide.
   - `discard=on` only if the backing store handles discards quickly. The guests mount btrfs with async discard; on a thin LVM pool or ZFS
     without a fast pool, a discard burst at boot can stall writes. Try `discard=off` for one run if the backing store is thin LVM or ZFS.
3. **The backing store** (`pvesm status`, `/etc/pve/storage.cfg`):
   - **ZFS:** every fsync goes through the ZIL. Without a SLOG on a fast device, a pool of spinning disks or consumer SSDs can take seconds per
     fsync under load. Check `zpool status` (one slow or failing disk drags the pool), `zpool iostat -l 1` during a reboot (the sync write wait
     columns), and `zfs get sync` on the VM's zvol (leave it `standard`; `disabled` is a test-rig-only shortcut).
   - **Thin LVM:** `lvs` data and metadata percentage. A pool near full, or its metadata near full, stalls writes.
   - **Any:** `lsblk` ROTA=1 under the VM disks means spinning disks; VM boots on spinning disks shared with other busy VMs will stall.
4. **The host's pressure during the reboot**: `/proc/pressure/io` and `/proc/pressure/cpu` (`some avg10` above a few percent during the stall
   window says the host was the bottleneck), `iostat -x 1` for the disk's `await`, and what else ran then (backups, `pvesr` replication, scrubs, other
   rig VMs rebooting).
5. **CPU contention**: the vCPU count of all running VMs against the host's cores, KSM (`/sys/kernel/mm/ksm/run`), ballooning on the rig VMs
   (turn it off for dmzd nodes), and stage C4 (affinity) if the host is overcommitted.

**What to send back**: the two tarballs, and the disk line and storage type of sa-a and sa-b. The assistant writes the findings here and adds a row
to *hosts.md*; a setting that fixes it becomes a line of `docs/install/PROXMOX.md` citing the run.

**In the guest** (no host change needed): the harness will run `ldconfig` after installing dmzd so phase Z measures a normal boot; the boot-health
check of Q-ALERT-2 would report a stall like this on any dmzd node, including field units.

### Findings: run 981 (2.0.27, discard off), with the host's samples

The owner turned `discard` off on sa-a and sa-b and took three host samples (one at rest, one over sa-b's reboot, one over sa-a's; the tarballs stay
private, outside the repository). Phase Z, run 981: 149 pass, 0 fail; dmzd's own boot check (R-ALERT-9) agreed with the rig's scan on sa-a.

| | sa-b, run 974 | sa-b, run 981 | sa-a, run 981 |
|---|---|---|---|
| kernel (firmware to userspace) | about 2 s | 10.9 s | 6.6 s |
| userspace to systemd-networkd | 33.4 s | 46.4 s | 33.1 s |
| networkd to network-online | 1.3 s | 0.9 s | 0.6 s |
| journald flush | 5.4 s / 1301 entries | 4.2 s / 1273 | 0.6 s / 1282 |
| clocksource watchdog timeout | yes | no | yes |

On sa-b, a mount, the console setup and the journal flush each took 10.7 s and ended together: the whole guest waited. Discard off did not help.

**The host.** The VM disks are Ceph RBD images (librbd inside QEMU, `cache=writeback`, `iothread=1`, `virtio-scsi-single`). Each host of the
cluster serves Ceph from two SATA SSDs and four 2 TB spinning SAS disks; the OSDs have no separate DB/WAL device in the inventory.

| Host, per 4-minute window | at rest | over sa-b's reboot | over sa-a's reboot |
|---|---|---|---|
| CPU idle; CPU pressure | 96 %; 0.1 % | 89 %; 0.1 % | 91 %; 0.1 % |
| IO pressure (some / full) | 1.1 / 1.0 % | 23.9 / 23.1 % | 18.7 / 18.1 % |
| each spinning OSD disk: writes, busy | 24 to 27 /s, 9 to 59 % | 108 to 145 /s, 55 to 77 % | 111 to 139 /s, 51 to 70 % |
| each spinning OSD disk: write wait | 15 to 23 ms | 70 to 90 ms | 63 to 76 ms |
| the two SSD OSDs: busy | 0.0 % | 0.3 % | 0.3 % |

**Reading.** The host's CPU was idle throughout; the IO was not. While the rig nodes installed packages and rebooted, the four spinning disks
went from about 25 to about 125 writes a second each, at 60 to 90 ms per write, and a quarter of the time every task on the host waiting on IO
was stalled. The SSDs stayed idle, so the pool behind the rig VMs lives on the spinning disks. A guest's fsync (the journal flush) and its
reads at boot (the kernel stage grew fivefold) go over the network to two or more replicas on those disks. The vCPU stall that the watchdog
reports is then most likely QEMU waiting on a storage request while holding its lock, not a lack of CPU: an inference, since the samples
are start and end counters only.

**What would fix it** (the owner's call; none is a dmzd change):

1. Put the rig VMs' disks on SSD OSDs: a CRUSH rule for device class `ssd`, a pool on it, `qm disk move <vmid> scsi0 <that pool>`.
2. Or give the spinning OSDs a BlueStore DB/WAL on SSD (the OSDs are recreated one at a time), which turns each small sync write into an SSD write.
3. Leave it, and accept slow boots on this host: dmzd's own part (networkd to online) stays under 1 s.

**Next samples.** `tools/pve-inventory.sh` now also collects Ceph's view (`ceph osd df tree`, the pools and their CRUSH rules, `ceph osd perf`,
which devices hold each OSD's DB) and, with `--sample`, reads the disks and the pressure once a second (`sample/series`), so a 10 s stall shows
inside the window.

## Who does what

| Step | Owner | Assistant |
|---|---|---|
| A, and every C change | runs the inventory, changes Proxmox, says when it is done | writes `hosts.md` from the tarballs |
| B, C, D runs | gives the go for each host change (the perf run itself is a rig suite run; the owner's go for this campaign covers it) | dispatches, waits in the background, fetches, writes `run-N.md`, compares |
| D1 to D3 | | dispatches `--suite "phases: P Q; irq: <mode>"`; the DUTs get their old values back at cleanup |
| E | reviews | writes the guides |

A perf run takes about 90 minutes and uses group `rig` **and** the rig SA nodes: no `rig-sa-*` run may be active, and none may start, while it runs
([RIG-ACCESS.md](RIG-ACCESS.md), "Phases that use both rigs").

## Log

| Date | Step | Result |
|---|---|---|
| 2026-11-27 | plan, tools (`pve-inventory.sh`, `nodeshape.py` in P and Q) | pushed in cb41232; B T0 is run 884 |
| 2026-11-27 | `irq:` option (`irqtune.py`, block `p-irq`, restored at cleanup) | built for D1 to D3 |
| 2026-11-27 | B: T0 run 884, T1 run 891 (2.0.16) | aggregate P/Q: T0 5643/5289, T1 5359/5453 Mbit/s (mean 5436, spread under 5 %; 13 % under the 2026-11 baseline of 6224). See *Findings from B* |
| 2026-11-27 | D3 `irq: rps` run 894, D2 `irq: pin` run 895, D1 `irq: balance-on` run 896 | see *Findings from D* |

## Findings from B (runs 884, 891)

- **hosta and hostc run 4 vCPUs on 2 vNIC queues** (`q=2/2`: the Proxmox NIC has `queues=2`, so `performance.queues: 4` cannot take effect); sa-a has 4 queues on 4 vCPUs. C1 (`queues=4` on hosta, hostb, hostc) is the first host change to make.
- irqbalance is **inactive** in every guest; virtio spreads the queue interrupts itself (queue 0 on CPUs 0-1, queue 1 on 2-3). D1 (balance-off) is a no-op on this rig.
- Steal is under 1 % on every node: the hosts are not oversubscribed.
- The firewalls are CPU-bound: about 80 % busy on every vCPU, softirq 30 to 46 %, the softirq imbalance 1.1 to 1.2 (even). Softnet drops 0, a few squeezes.
- DUTs use the CPU type `host` (Xeon E5-2630 v3); the clients use a generic `QEMU Virtual CPU version 2.5+`, which only matters for traffic the clients encrypt (none in P and Q).
- T0 ran while rig 1b's takeover tests were on rig 1's LAN segment (RIG-NETWORK.md, 2026-11-27); T1 ran alone. Their difference is inside the noise.

## Findings from D (runs 894 to 896, against T0 884 and T1 891)

| Run | Change | P / Q aggregate Mbit/s | Retransmits | CPU (hosta, hostc, sa-a) | Verdict |
|---|---|---|---|---|---|
| 894 | `irq: rps` (all CPUs on every rx queue) | 5398 / 4863 (mean 5.6 % under the baseline) | 10 % fewer | hosta lower in Q; hosta softirq imbalance 1.2 to 1.45 | **no gain, keep RPS off** |
| 895 | `irq: pin` (queue *i* on CPU *i*) | 5294 / 5453 (noise) | **about 50 % more** | noise | **worse: keep virtio's own spread** (with 2 queues on 4 vCPUs, pinning leaves CPUs 2 and 3 without a queue; virtio spreads queue 0 on 0-1 and queue 1 on 2-3) |
| 896 | `irq: balance-on` | P 5792; Q failed | | | **not measurable**: irqbalance is not installed in the guests (the option did nothing), and Q failed on an HA failover under WAN load ([Q-HA-34](../decision/Q-HA-34.md)): a guarded VIP pair treats one missed gateway ping as a WAN failure |

So, inside the guest: leave interrupts alone (virtio's spread, no RPS, no irqbalance needed). What is left is on the host: C1 (`queues=4` on hosta, hostb
and hostc; the apply's `ethtool -L combined 4` logs `requested channel count exceeds maximum` on them today) and the rest of stage C.

