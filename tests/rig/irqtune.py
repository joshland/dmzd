#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The guest interrupt option of the performance phases (docs/ci/PROXMOX-TUNING.md, stage D). Stdlib only.

tests/rig/SUITE line:  `irq: <mode> [<mode> ...]`
  base         no change (the default)
  balance-on   irqbalance running in the guest for the run
  balance-off  irqbalance stopped for the run
  pin          irqbalance stopped; queue i of every NIC (its rx and tx interrupt) on CPU i mod N, and the tx queue's XPS mask to match
  rps          RPS on every rx queue of every NIC, all CPUs

The harness applies it on the DUTs after the setup and before the load window (the shape line then shows the result), keeps what it changed
in SAVED, and puts it back at cleanup. It is never a dmzd setting: no gateway.yml key carries it (CLAUDE.md, no behaviour without a requirement).
"""
import json
import os
import re
import subprocess

import nodeshape

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE_FILE = os.path.join(HERE, "SUITE")
SAVED = "/var/tmp/irqtune-saved.json"
MODES = ("base", "balance-on", "balance-off", "pin", "rps")


class OptionError(ValueError):
    pass


def parse(text):
    """The `irq:` line of a SUITE text -> sorted modes ([] when absent or base)."""
    out = set()
    for ln in text.splitlines():
        if not ln.lower().startswith("irq:"):
            continue
        for tok in ln.split(":", 1)[1].split():
            low = tok.lower()
            if low not in MODES:
                raise OptionError(f"irq: unknown mode {tok!r} (known: {', '.join(MODES)})")
            if low != "base":
                out.add(low)
    if "balance-on" in out and out & {"balance-off", "pin"}:
        raise OptionError("irq: balance-on cannot go with balance-off or pin (pin stops irqbalance)")
    return sorted(out)


def requested(path=SUITE_FILE):
    try:
        with open(path) as fh:
            return parse(fh.read())
    except OSError:
        return []


def cpumask(cpus):
    """CPU numbers -> the kernel's hex mask, comma-separated in 32-bit groups ("f", "1,00000000")."""
    v = 0
    for c in cpus:
        v |= 1 << c
    s = f"{v:x}"
    groups = []
    while len(s) > 8:
        groups.insert(0, s[-8:])
        s = s[:-8]
    groups.insert(0, s)
    return ",".join(groups)


def queue_irqs(irqs, nic, dev):
    """{irq: {"name"}} -> {queue: {"rx": irq, "tx": irq}} for one NIC. virtio: virtioN-input.Q is rx, virtioN-output.Q is tx; other drivers:
    one combined interrupt per queue, named after the NIC and ending in its number (eth0-TxRx-3), used for both."""
    out = {}
    for irq, v in irqs.items():
        name = v["name"]
        if dev.startswith("virtio"):
            m = re.fullmatch(re.escape(dev) + r"-(input|output)\.(\d+)", name)
            if m:
                out.setdefault(int(m.group(2)), {})["rx" if m.group(1) == "input" else "tx"] = irq
        else:
            m = re.fullmatch(re.escape(nic) + r"\b.*?(\d+)", name)
            if m:
                out.setdefault(int(m.group(1)), {}).update(rx=irq, tx=irq)
    return out


def plan(modes, nics, ncpu):
    """modes, {nic: {"queues": {q: {"rx", "tx"}}, "rx_queues": [names], "tx_queues": [names]}}, ncpu -> (service, [(path, value)]).
    service is "stop", "start" or None (irqbalance)."""
    service = "stop" if ("balance-off" in modes or "pin" in modes) else ("start" if "balance-on" in modes else None)
    writes = []
    for nic, n in sorted(nics.items()):
        if "pin" in modes:
            for q, irq in sorted(n["queues"].items()):
                cpu = q % ncpu
                for irqno in sorted({irq.get("rx"), irq.get("tx")} - {None}, key=int):
                    writes.append((f"/proc/irq/{irqno}/smp_affinity_list", str(cpu)))
            for txq in n["tx_queues"]:
                q = int(txq.split("-")[1])
                writes.append((f"/sys/class/net/{nic}/queues/{txq}/xps_cpus", cpumask([q % ncpu])))
        if "rps" in modes:
            for rxq in n["rx_queues"]:
                writes.append((f"/sys/class/net/{nic}/queues/{rxq}/rps_cpus", cpumask(range(ncpu))))
    # one write per path, the last wins (pin and rps never touch the same file)
    seen = {}
    for p, v in writes:
        seen[p] = v
    return service, sorted(seen.items())


def _read(p):
    try:
        with open(p) as fh:
            return fh.read().strip()
    except OSError:
        return None


def _write(p, v):
    try:
        with open(p, "w") as fh:
            fh.write(v)
        return True
    except OSError:
        return False


def _irqbalance(action):
    if action == "is-active":
        p = subprocess.run(["systemctl", "is-active", "irqbalance"], capture_output=True, text=True)
        return p.stdout.strip()
    p = subprocess.run(["systemctl", action, "irqbalance"], capture_output=True, text=True)
    return p.returncode == 0


def live_nics():
    devs = nodeshape.nics()
    irqs = nodeshape.parse_interrupts(nodeshape._read("/proc/interrupts"), nodeshape.nic_irq_pattern(devs))
    out = {}
    for nic, dev in devs.items():
        qdir = f"/sys/class/net/{nic}/queues"
        names = sorted(os.listdir(qdir)) if os.path.isdir(qdir) else []
        out[nic] = {"queues": queue_irqs(irqs, nic, dev), "rx_queues": [q for q in names if q.startswith("rx-")],
                    "tx_queues": [q for q in names if q.startswith("tx-")]}
    return out


def apply(modes):
    """Apply on this node; keep the old values in SAVED. -> (ok, text)."""
    if not modes:
        return True, "irq: base (no change)"
    service, writes = plan(modes, live_nics(), os.cpu_count() or 1)
    saved = {"irqbalance": _irqbalance("is-active"), "files": {p: _read(p) for p, _ in writes}}
    with open(SAVED, "w") as fh:
        json.dump(saved, fh)
    notes = []
    if service:
        if saved["irqbalance"] in ("", "unknown") and service == "start":
            return False, "irq: balance-on asked, irqbalance is not installed"
        ok = _irqbalance(service)
        notes.append(f"irqbalance {service} {'ok' if ok else 'FAILED'} (was {saved['irqbalance']})")
    bad = []
    for p, v in writes:
        if not _write(p, v):
            bad.append(p)
    # read back: the affinity file prints the list, the masks print with leading zero groups
    wrong = [p for p, v in writes if p not in bad and (_read(p) or "").lstrip("0,") != v.lstrip("0,")]
    notes.append(f"{len(writes) - len(bad) - len(wrong)}/{len(writes)} files set")
    if bad or wrong:
        notes.append(f"failed {bad + wrong}")
    return not (bad or wrong), f"irq: {' '.join(modes)}: " + "; ".join(notes)


def restore():
    """Put back what apply changed. -> text."""
    try:
        with open(SAVED) as fh:
            saved = json.load(fh)
    except (OSError, ValueError):
        return "irq: nothing to restore"
    n = sum(1 for p, v in saved.get("files", {}).items() if v is not None and _write(p, v))
    was = saved.get("irqbalance")
    if was == "active":
        _irqbalance("start")
    elif was in ("inactive", "failed"):
        _irqbalance("stop")
    os.remove(SAVED)
    return f"irq: restored {n} files, irqbalance back to {was}"
