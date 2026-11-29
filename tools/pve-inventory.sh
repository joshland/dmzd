#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# pve-inventory.sh: read-only collection of a Proxmox VE host's shape for dmzd tuning (docs/ci/PROXMOX-TUNING.md).
#
#   pve-inventory.sh [--out DIR] [--sample SECONDS] [--vm VMID ...]
#
# Run as root on the Proxmox host. It changes nothing: it reads /proc, /sys and the Proxmox configuration, and runs only
# commands that print (pveversion, qm config, ethtool -i/-l/-g/-k/-c/-S, bridge, ip, lscpu, ps). It writes only into its
# output directory and the tarball next to it.
#
#   --out DIR        where to write (default /root); the result is DIR/dmzd-pve-<host>-<time>.tar.gz
#   --sample SECS    also read the changing counters (CPU, interrupts, softirqs, softnet, every QEMU and vhost thread) at the
#                    start and the end of a SECS window: start it when a rig performance run's load starts (the P or Q flows),
#                    or just before a phase Z reboot; the disks and the IO and CPU pressure are also read once a second
#                    (sample/series), so a stall of a few seconds shows inside the window
#   --vm VMID        limit the VM detail to these VMs (repeatable; default every VM on the host)
#
# The tarball holds this host's addresses, MACs and VM names: it is private. Copy it to samples/pve/ in the dmzd
# checkout (git-ignored), never into a committed path or a bug report. Cloud-init passwords and SSH keys are blanked.
set -u
export LC_ALL=C

OUT=/root
SAMPLE=0
VMS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --sample) SAMPLE="$2"; shift 2 ;;
        --vm) VMS+=("$2"); shift 2 ;;
        -h|--help) sed -n '3,20p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
case "$SAMPLE" in ''|*[!0-9]*) echo "--sample takes whole seconds" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root (it reads /proc/*/task and qm config)" >&2; exit 2; }
command -v pveversion >/dev/null || echo "warning: pveversion not found; is this a Proxmox host?" >&2

HOST=$(hostname -s)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="dmzd-pve-$HOST-$STAMP"
D="$OUT/$NAME"
mkdir -p "$D" || exit 1

# run FILE CMD...: the command's output (and its exit status) into FILE; a missing command is noted, never fatal
run() {
    local f="$D/$1"; shift
    mkdir -p "$(dirname "$f")"
    if command -v "$1" >/dev/null 2>&1; then
        { echo "# $*"; "$@" 2>&1; echo "# exit $?"; } >>"$f"
    else
        echo "# $1: not installed" >>"$f"
    fi
}
# cat_glob FILE GLOB...: every matching file as "path: content", one per line
cat_glob() {
    local f="$D/$1"; shift
    mkdir -p "$(dirname "$f")"
    local p
    for p in "$@"; do [ -r "$p" ] && printf '%s: %s\n' "$p" "$(tr '\n' ' ' <"$p")"; done >>"$f" 2>/dev/null
}

echo "collecting into $D"

# ---- the host ----
run host/version.txt pveversion -v
run host/version.txt uname -a
cat_glob host/version.txt /etc/os-release /proc/cmdline
run host/uptime.txt uptime
run host/cluster.txt pvecm status
run host/storage.txt pvesm status
# storage detail for boot stalls (PROXMOX-TUNING.md, "Boot stalls"): what backs the VM disks, its sync behaviour, and the host's IO and CPU pressure
cat_glob host/storage.txt /etc/pve/storage.cfg
run host/storage-zfs.txt zpool status
run host/storage-zfs.txt zpool list -v
run host/storage-zfs.txt zfs get -t filesystem,volume sync,compression,volblocksize,recordsize,primarycache
run host/storage-lvm.txt lvs -a -o lv_name,vg_name,lv_size,data_percent,metadata_percent,pool_lv,lv_attr
run host/storage-lvm.txt pvs
run host/storage-disks.txt lsblk -o NAME,SIZE,ROTA,TYPE,MODEL,TRAN,SCHED,MOUNTPOINT
cat_glob host/pressure.txt /proc/pressure/cpu /proc/pressure/io /proc/pressure/memory

# ---- CPU, power, memory ----
run cpu/lscpu.txt lscpu
run cpu/lscpu-e.txt lscpu -e
run cpu/numa.txt numactl -H
cat_glob cpu/smt.txt /sys/devices/system/cpu/smt/control /sys/devices/system/cpu/smt/active
cat_glob cpu/freq.txt /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor /sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference \
    /sys/devices/system/cpu/intel_pstate/status /sys/devices/system/cpu/amd_pstate/status /sys/devices/system/cpu/cpufreq/boost
cat_glob cpu/idle.txt /sys/devices/system/cpu/cpu0/cpuidle/state*/name /sys/devices/system/cpu/cpu0/cpuidle/state*/latency \
    /sys/devices/system/cpu/cpu0/cpuidle/state*/disable /sys/module/intel_idle/parameters/max_cstate
cat_glob cpu/isolation.txt /sys/devices/system/cpu/isolated /sys/devices/system/cpu/nohz_full
cat /proc/meminfo >"$D/cpu/meminfo.txt" 2>&1
cat_glob cpu/mm.txt /sys/kernel/mm/ksm/run /sys/kernel/mm/ksm/pages_sharing /sys/kernel/mm/ksm/pages_shared \
    /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/transparent_hugepage/defrag /proc/sys/vm/nr_hugepages /proc/sys/vm/swappiness
[ -r /proc/spl/kstat/zfs/arcstats ] && grep -E '^(size|c_max|c_min) ' /proc/spl/kstat/zfs/arcstats >"$D/cpu/zfs-arc.txt"
run cpu/ksmtuned.txt systemctl is-active ksmtuned

# ---- interrupts ----
run irq/irqbalance.txt systemctl is-active irqbalance
cat_glob irq/irqbalance.txt /etc/default/irqbalance /etc/sysconfig/irqbalance
cat /proc/interrupts >"$D/irq/interrupts.txt"
cat /proc/softirqs >"$D/irq/softirqs.txt"
cat /proc/net/softnet_stat >"$D/irq/softnet_stat.txt"
for p in /proc/irq/[0-9]*; do
    n=${p##*/}
    printf '%s %s %s\n' "$n" "$(cat "$p/smp_affinity_list" 2>/dev/null)" "$(cat "$p/effective_affinity_list" 2>/dev/null)"
done >"$D/irq/affinity.txt"

# ---- NICs and bridges ----
run net/links.txt ip -d link show
run net/addr.txt ip -br addr
run net/route.txt ip route show table all
run net/bridge-link.txt bridge -d link show
run net/bridge-vlan.txt bridge vlan show
cat_glob net/interfaces.txt /etc/network/interfaces
for f in /etc/network/interfaces.d/*; do [ -r "$f" ] && cat_glob net/interfaces.txt "$f"; done
run net/ovs.txt ovs-vsctl show
for br in /sys/class/net/*/bridge; do
    b=$(basename "$(dirname "$br")")
    cat_glob "net/bridges/$b.txt" "$br/vlan_filtering" "$br/stp_state" "$br/multicast_snooping" "$br/multicast_querier" "$br/nf_call_iptables" \
        "/sys/class/net/$b/mtu"
done
for dev in /sys/class/net/*/device; do
    nic=$(basename "$(dirname "$dev")")
    case "$(readlink -f "$dev")" in */virtio*) continue ;; esac
    f="net/nics/$nic.txt"
    for o in -i -l -g -k -c -S; do run "$f" ethtool "$o" "$nic"; done
    cat_glob "$f" "/sys/class/net/$nic/device/numa_node" "/sys/class/net/$nic/mtu" "/sys/class/net/$nic/speed" \
        /sys/class/net/"$nic"/queues/rx-*/rps_cpus /sys/class/net/"$nic"/queues/tx-*/xps_cpus
    pci=$(basename "$(readlink -f "$dev")")
    run "$f" lspci -vv -s "$pci"
done
cat_glob net/sysctl.txt /proc/sys/net/bridge/bridge-nf-call-iptables /proc/sys/net/bridge/bridge-nf-call-ip6tables \
    /proc/sys/net/bridge/bridge-nf-call-arptables /proc/sys/net/core/netdev_max_backlog /proc/sys/net/core/netdev_budget \
    /proc/sys/net/core/netdev_budget_usecs /proc/sys/net/core/rmem_max /proc/sys/net/core/wmem_max /proc/sys/net/core/default_qdisc \
    /proc/sys/net/ipv4/ip_forward
run net/firewall.txt pve-firewall status
{ echo "fwbr: $(ls -d /sys/class/net/fwbr* 2>/dev/null | wc -l)"; echo "tap: $(ls -d /sys/class/net/tap* 2>/dev/null | wc -l)"
  echo "nft lines: $(nft list ruleset 2>/dev/null | wc -l)"; echo "iptables-save lines: $(iptables-save 2>/dev/null | wc -l)"; } >>"$D/net/firewall.txt"
run net/qdisc.txt tc -s qdisc show

# ---- the VMs ----
run vm/list.txt qm list
run vm/ct-list.txt pct list
if [ ${#VMS[@]} -eq 0 ]; then
    for c in /etc/pve/qemu-server/*.conf; do [ -e "$c" ] && VMS+=("$(basename "$c" .conf)"); done
fi
for id in "${VMS[@]}"; do
    f="$D/vm/$id.txt"
    # blank secrets: cloud-init password and keys
    qm config "$id" 2>&1 | sed -E 's/^(cipassword|sshkeys):.*/\1: <blanked>/' >"$f"
    pid=$(cat "/var/run/qemu-server/$id.pid" 2>/dev/null)
    if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
        { echo "# pid $pid"; taskset -cp "$pid" 2>&1; echo "# threads: tid psr pcpu comm"; ps -L -o tid=,psr=,pcpu=,comm= -p "$pid"; } >>"$f"
        for tap in /sys/class/net/tap"${id}"i*; do
            [ -e "$tap" ] && cat_glob "vm/$id.txt" "$tap/mtu" "$tap/tx_queue_len" "$tap/brport/bridge/uevent"
        done
    else
        echo "# not running" >>"$f"
    fi
done
ps -eLo pid=,tid=,psr=,pcpu=,comm= | awk '$5 ~ /^vhost-/' >"$D/vm/vhost-threads.txt"

# ---- Ceph (when this host is part of a Ceph cluster): which devices back which pool, and how fast the OSDs are ----
if command -v ceph >/dev/null 2>&1 && { [ -r /etc/pve/ceph.conf ] || [ -r /etc/ceph/ceph.conf ]; }; then
    run host/ceph.txt ceph -s
    run host/ceph.txt ceph df detail
    run host/ceph.txt ceph osd df tree
    run host/ceph.txt ceph osd pool ls detail
    run host/ceph.txt ceph osd crush rule dump
    run host/ceph.txt ceph osd perf
    { echo "# ceph osd metadata (device, class and BlueStore DB/WAL placement)"
      ceph osd metadata 2>&1 | grep -E '"(id|hostname|devices|bluestore_bdev_rotational|bluefs_dedicated_db|bluefs_dedicated_wal|bluefs_db_devices|bluefs_wal_devices|osd_objectstore)"'
    } >>"$D/host/ceph.txt"
fi

# ---- the window (optional) ----
# sample TAG: the changing counters, raw, for an offline delta
sample() {
    local s="$D/sample/$1"
    mkdir -p "$s"
    date -u +%s.%N >"$s/time"
    cat /proc/stat >"$s/stat"; cat /proc/interrupts >"$s/interrupts"; cat /proc/softirqs >"$s/softirqs"; cat /proc/net/softnet_stat >"$s/softnet"
    cat /proc/net/dev >"$s/netdev"
    cat /proc/diskstats >"$s/diskstats"; cat /proc/pressure/cpu /proc/pressure/io >"$s/pressure" 2>/dev/null
    local id pid t
    for id in "${VMS[@]}"; do
        pid=$(cat "/var/run/qemu-server/$id.pid" 2>/dev/null) || continue
        for t in /proc/"$pid"/task/*; do
            printf '%s %s %s\n' "$id" "$(cat "$t/comm" 2>/dev/null | tr ' ' '_')" "$(cat "$t/stat" 2>/dev/null)"
        done
    done >"$s/qemu-threads"
    for t in $(awk '{print $2}' "$D/vm/vhost-threads.txt"); do
        printf '%s %s\n' "$(cat "/proc/$t/comm" 2>/dev/null)" "$(cat "/proc/$t/stat" 2>/dev/null)"
    done >"$s/vhost-threads"
}
if [ "$SAMPLE" -gt 0 ]; then
    echo "sampling for $SAMPLE s"
    sample start
    mkdir -p "$D/sample"
    end=$(( $(date +%s) + SAMPLE ))
    while [ "$(date +%s)" -lt "$end" ]; do   # once a second: the whole disks and the pressure, raw
        { echo "@ $(date -u +%s.%N)"; awk '$3 ~ /^(sd[a-z]+|nvme[0-9]+n[0-9]+|vd[a-z]+|rbd[0-9]+)$/' /proc/diskstats
          sed 's/^/io /' /proc/pressure/io; sed 's/^/cpu /' /proc/pressure/cpu; } >>"$D/sample/series" 2>/dev/null
        sleep 1
    done
    sample end
fi

tar -C "$OUT" -czf "$D.tar.gz" "$NAME" && rm -rf "$D"
echo "done: $D.tar.gz (private: copy it to samples/pve/ in the dmzd checkout)"
