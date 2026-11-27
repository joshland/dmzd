#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The node's shape and where its packet work lands, for the performance phases (docs/ci/PROXMOX-TUNING.md). Stdlib only, read-only.

    shape()            what the guest looks like: vCPUs, CPU model, clocksource, NUMA, irqbalance, and per NIC the driver, the queues in use,
                       the RPS/XPS masks and each queue interrupt's CPU affinity
    snapshot()         one reading of the counters that change: per-CPU time (steal included), per-CPU NET_RX/NET_TX softirqs, the softnet
                       counters per CPU, and the per-CPU counts of every NIC queue interrupt
    delta(a, b, secs)  what happened between two snapshots: per CPU busy/softirq/steal %, NET_RX per second, softnet drops and squeezes, and per
                       queue interrupt its rate and the CPU that served most of it
    shape_line(), percpu_line()   one log line each (the results file copies them)

Every parser takes the file's text, so the tests feed it fixtures (tests/test_nodeshape.py).
"""
import glob
import os
import re
import subprocess

CPU_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
NIC_GLOBS = ("/sys/class/net/ens*", "/sys/class/net/enp*", "/sys/class/net/eth*", "/sys/class/net/wan*", "/sys/class/net/lan*",
             "/sys/class/net/ha*")


def _read(path, default=""):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return default


def _run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 127, ""


# ---- parsers (text in, data out) ----

def parse_stat(text):
    """/proc/stat -> {"cpu0": {"user": ..., "steal": ...}, ...} (per CPU only, not the aggregate line)."""
    out = {}
    for ln in text.splitlines():
        f = ln.split()
        if f and f[0].startswith("cpu") and f[0] != "cpu":
            vals = [int(x) for x in f[1:1 + len(CPU_FIELDS)]] + [0] * len(CPU_FIELDS)
            out[f[0]] = dict(zip(CPU_FIELDS, vals))
    return out


def parse_softirqs(text, names=("NET_RX", "NET_TX")):
    """/proc/softirqs -> {"NET_RX": [per-CPU counts], ...}."""
    out = {}
    for ln in text.splitlines():
        f = ln.split()
        if f and f[0].rstrip(":") in names:
            out[f[0].rstrip(":")] = [int(x) for x in f[1:]]
    return out


def parse_softnet(text):
    """/proc/net/softnet_stat -> {cpu: (processed, dropped, time_squeeze)}. Column 13 is the CPU when present (offline CPUs have no line)."""
    out = {}
    for i, ln in enumerate(text.splitlines()):
        f = ln.split()
        if len(f) < 3:
            continue
        cpu = int(f[12], 16) if len(f) > 12 else i
        out[cpu] = (int(f[0], 16), int(f[1], 16), int(f[2], 16))
    return out


def parse_interrupts(text, match=None):
    """/proc/interrupts -> {irq: {"name": last field, "counts": [per CPU]}} for numbered lines whose name matches `match` (a regex)."""
    lines = text.splitlines()
    if not lines:
        return {}
    ncpu = len(lines[0].split())
    rx = re.compile(match) if match else None
    out = {}
    for ln in lines[1:]:
        f = ln.split()
        if not f or not f[0].rstrip(":").isdigit():
            continue
        counts = [int(x) for x in f[1:1 + ncpu] if x.isdigit()]
        name = f[-1]
        if rx and not rx.search(name):
            continue
        out[f[0].rstrip(":")] = {"name": name, "counts": counts}
    return out


def nic_irq_pattern(nic_devs):
    """The interrupt names of the NICs' queues: virtioN-input.Q/output.Q for virtio, else the NIC name (most drivers use eth0-TxRx-0 and so on)."""
    alts = []
    for nic, dev in sorted(nic_devs.items()):
        alts.append(re.escape(dev) + r"-(input|output|virtqueues)" if dev.startswith("virtio") else re.escape(nic) + r"\b")
    return "(" + "|".join(alts) + ")" if alts else r"^$"


# ---- readers (the live system) ----

def nics():
    """{nic: device} for the physical-looking NICs (virtioN for virtio-net, else the PCI address or the driver's name)."""
    out = {}
    for path in sorted({p for g in NIC_GLOBS for p in glob.glob(g)}):
        dev = os.path.join(path, "device")
        if not os.path.exists(dev):
            continue                                    # a bridge, macvlan, wg, vlan: no device of its own
        out[os.path.basename(path)] = os.path.basename(os.path.realpath(dev))
    return out


def _channels(nic):
    rc, out = _run(["ethtool", "-l", nic])
    if rc:
        return None
    cur = out.split("Current hardware settings:")[-1]
    m = re.search(r"Combined:\s+(\d+)", cur)
    mx = re.search(r"Combined:\s+(\d+)", out)
    return {"combined": int(m.group(1)) if m else None, "max": int(mx.group(1)) if mx else None}


def _driver(nic):
    rc, out = _run(["ethtool", "-i", nic])
    m = re.search(r"^driver:\s*(\S+)", out, re.M)
    return m.group(1) if m else "?"


def _masks(nic, kind):
    vals = {_read(p).strip() for p in glob.glob(f"/sys/class/net/{nic}/queues/{kind[0]}x-*/{kind}_cpus")}
    vals.discard("")
    return ",".join(sorted(vals)) or "-"


def shape():
    devs = nics()
    pat = nic_irq_pattern(devs)
    irqs = parse_interrupts(_read("/proc/interrupts"), pat)
    model = re.search(r"^model name\s*:\s*(.+)$", _read("/proc/cpuinfo"), re.M)
    flags = re.search(r"^flags\s*:\s*(.+)$", _read("/proc/cpuinfo"), re.M)
    flags = set(flags.group(1).split()) if flags else set()
    rc, irqb = _run(["systemctl", "is-active", "irqbalance"])
    nic_info = {}
    for nic, dev in devs.items():
        mine = {k: v for k, v in irqs.items() if re.search(nic_irq_pattern({nic: dev}), v["name"])}
        nic_info[nic] = {
            "dev": dev, "driver": _driver(nic), "channels": _channels(nic), "mtu": _read(f"/sys/class/net/{nic}/mtu").strip(),
            "rps": _masks(nic, "rps"), "xps": _masks(nic, "xps"),
            "irq_affinity": {v["name"]: _read(f"/proc/irq/{k}/smp_affinity_list").strip() for k, v in sorted(mine.items(), key=lambda kv: int(kv[0]))},
        }
    return {
        "cpus": os.cpu_count(), "model": model.group(1).strip() if model else "?",
        "hypervisor": "hypervisor" in flags, "aes": "aes" in flags, "avx2": "avx2" in flags,
        "numa_nodes": len(glob.glob("/sys/devices/system/node/node[0-9]*")),
        "clocksource": _read("/sys/devices/system/clocksource/clocksource0/current_clocksource").strip() or "?",
        "irqbalance": (irqb.strip() or "unknown"), "irq_pattern": pat, "nics": nic_info,
    }


def snapshot(pattern):
    return {
        "stat": parse_stat(_read("/proc/stat")),
        "softirqs": parse_softirqs(_read("/proc/softirqs")),
        "softnet": parse_softnet(_read("/proc/net/softnet_stat")),
        "irqs": parse_interrupts(_read("/proc/interrupts"), pattern),
    }


# ---- the window ----

def delta(a, b, secs):
    """-> {"cpu": {cpu: {"busy", "softirq", "steal", "net_rx_s"}}, "drops", "squeeze", "irqs": {name: {"rate", "top_cpu", "top_share"}}}."""
    secs = max(secs, 1e-9)
    cpu = {}
    rx0, rx1 = a["softirqs"].get("NET_RX", []), b["softirqs"].get("NET_RX", [])
    for name, s1 in sorted(b["stat"].items(), key=lambda kv: int(kv[0][3:])):
        s0 = a["stat"].get(name)
        if not s0:
            continue
        d = {k: s1[k] - s0[k] for k in CPU_FIELDS}
        tot = sum(d.values()) or 1
        i = int(name[3:])
        cpu[i] = {
            "busy": 100.0 * (tot - d["idle"] - d["iowait"]) / tot,
            "softirq": 100.0 * d["softirq"] / tot,
            "steal": 100.0 * d["steal"] / tot,
            "net_rx_s": (rx1[i] - rx0[i]) / secs if i < len(rx0) and i < len(rx1) else 0.0,
        }
    drops = sum(b["softnet"][c][1] - a["softnet"].get(c, (0, 0, 0))[1] for c in b["softnet"])
    squeeze = sum(b["softnet"][c][2] - a["softnet"].get(c, (0, 0, 0))[2] for c in b["softnet"])
    irqs = {}
    for k, v in b["irqs"].items():
        c0 = a["irqs"].get(k, {"counts": [0] * len(v["counts"])})["counts"]
        d = [x - y for x, y in zip(v["counts"], c0)]
        total = sum(d)
        if total <= 0:
            continue
        top = max(range(len(d)), key=lambda j: d[j])
        irqs[v["name"]] = {"rate": total / secs, "top_cpu": top, "top_share": 100.0 * d[top] / total}
    return {"cpu": cpu, "drops": drops, "squeeze": squeeze, "irqs": irqs}


def imbalance(cpu):
    """Hottest CPU's softirq share over the mean (1.0 = even; with N CPUs, N means all on one)."""
    vals = [c["softirq"] for c in cpu.values()]
    mean = sum(vals) / len(vals) if vals else 0.0
    return max(vals) / mean if mean > 0 else 0.0


def shape_line(s):
    parts = [f"cpus={s['cpus']}", f"model={s['model'].replace(' ', '_')}", f"numa={s['numa_nodes']}", f"clock={s['clocksource']}",
             f"irqbalance={s['irqbalance']}"]
    for nic, n in sorted(s["nics"].items()):
        ch = n["channels"] or {}
        aff = ";".join(f"{k}>{v}" for k, v in n["irq_affinity"].items())
        parts.append(f"{nic}[{n['driver']} q={ch.get('combined')}/{ch.get('max')} mtu={n['mtu']} rps={n['rps']} xps={n['xps']} irq={aff or '-'}]")
    return " ".join(parts)


def percpu_line(d):
    cpus = " ".join(f"cpu{i}:{c['busy']:.0f}/{c['softirq']:.0f}/{c['steal']:.1f}/{c['net_rx_s'] / 1000:.1f}k" for i, c in sorted(d["cpu"].items()))
    steal = max((c["steal"] for c in d["cpu"].values()), default=0.0)
    irq = " ".join(f"{n}>cpu{v['top_cpu']}({v['top_share']:.0f}%,{v['rate'] / 1000:.1f}k/s)" for n, v in sorted(d["irqs"].items()))
    return (f"busy/softirq/steal%/netrx: {cpus} | imbalance={imbalance(d['cpu']):.2f} steal_max={steal:.1f} drops={d['drops']} "
            f"squeeze={d['squeeze']} | irq {irq or '-'}")
