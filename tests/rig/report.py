#!/usr/bin/env python3
"""Merge the per-node JSON files from collect_node.py into one Markdown report.

    report.py SRC [--rig tests/rig/rig.json] [--compare OLD] > rig-inventory.md

SRC is a directory holding either the per-node JSON files or fetched job logs (ci-logs/run-N/,
from `ci_logs.py fetch`): the RIGJSON| lines in the logs are verified (checksums, missing lines)
and decoded, so no artifact is needed. --compare OLD (same kinds of source) lists, per node, the
sections whose fingerprint changed since that run.

Shows each node, its NICs and MACs (for gateway.yml `match.mac`), the DHCP lease on the
client net (to pick static addresses for HA), which NICs share an L2 network (from the
beacon exchange) compared with rig.json, missing tools, and every finding.
"""
import argparse
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rigjson  # noqa: E402


def load(d, problems=None):
    """-> {node: data} from JSON files and from RIGJSON lines in *.log files under d.
    Damaged or incomplete log documents are listed in `problems` ({node: [text]}) and skipped."""
    out = {}
    problems = {} if problems is None else problems
    for p in sorted(glob.glob(os.path.join(d, "**", "*.json"), recursive=True)):
        try:
            data = json.load(open(p))
        except ValueError:
            continue
        node = (data.get("identity") or {}).get("node") if isinstance(data, dict) else None
        if node:
            out[node] = data
    for p in sorted(glob.glob(os.path.join(d, "**", "*.log"), recursive=True)):
        with open(p, errors="replace") as fh:
            text = fh.read()
        for node, (data, bad) in rigjson.decode(text).items():
            if data is not None and node not in out:
                out[node] = data
            if bad:
                problems.setdefault(node, []).extend(f"{os.path.basename(p)}: {b}" for b in bad)
    return out


def groups(nodes):
    """Union-find over (node:iface) pairs that heard each other."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for node, d in nodes.items():
        heard = (d.get("l2") or {}).get("heard") or {}
        for iface, peers in heard.items():
            a = f"{node}:{iface}"
            find(a)
            for peer in peers:
                if not peer.startswith("_"):
                    parent[find(a)] = find(peer)
    g = {}
    for x in parent:
        g.setdefault(find(x), []).append(x)
    return sorted((sorted(v) for v in g.values()), key=lambda v: v[0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--compare", metavar="OLD", help="earlier run (dir) to compare fingerprints against")
    ap.add_argument("--rig", default=os.path.join(HERE, "rig.json"))
    a = ap.parse_args()
    problems = {}
    nodes = load(a.dir, problems)
    rig = json.load(open(a.rig)) if os.path.exists(a.rig) else {"nodes": {}, "networks": {}}
    w = sys.stdout.write
    w("# Rig inventory\n\n")
    missing = [n for n in rig.get("nodes", {}) if n not in nodes]
    w(f"Nodes reported: {', '.join(sorted(nodes)) or 'none'}.")
    w(f" **Missing: {', '.join(missing)}.**\n\n" if missing else "\n\n")
    for n, bad in sorted(problems.items()):
        for b in bad:
            w(f"- **{n}** result lines damaged: {b}\n")
    if problems:
        w("\n")
    fps = {n: (d.get("fingerprint") or {}) for n, d in nodes.items()}
    runs = sorted({str((d.get("meta") or {}).get("run_id")) for d in nodes.values()})
    w(f"Run: {', '.join(runs) or '?'}. Fingerprint: `{rigjson._h({n: f.get('id') for n, f in sorted(fps.items())})}` "
      f"(" + ", ".join(f"{n} `{f.get('id', '?')}`" for n, f in sorted(fps.items())) + ").\n\n")

    w("## Nodes\n\n| node | os | kernel | virt | cpus | mem MB | runner root | clock sync |\n|---|---|---|---|---|---|---|---|\n")
    for n, d in sorted(nodes.items()):
        i, h = d.get("identity", {}), d.get("hardware", {})
        ntp = "NTPSynchronized=yes" in (d.get("time", {}).get("timedatectl", ""))
        w(f"| {n} | {i.get('os')} | {i.get('kernel')} | {i.get('virt')} | {h.get('cpus')} | "
          f"{h.get('mem_mb')} | {(d.get('runner') or {}).get('is_root')} | {'yes' if ntp else 'NO'} |\n")

    w("\n## NICs (use these MACs in gateway.yml)\n\n| node | nic | expected net | mac | state | carrier | speed | driver | ipv4 |\n|---|---|---|---|---|---|---|---|---|\n")
    for n, d in sorted(nodes.items()):
        exp = rig.get("nodes", {}).get(n, {}).get("nics", {})
        for nic, i in sorted((d.get("nics") or {}).items()):
            w(f"| {n} | {nic} | {exp.get(nic, '?')} | `{i.get('mac')}` | {i.get('state')} | "
              f"{i.get('carrier')} | {i.get('speed')} | {i.get('driver')} | {', '.join(i.get('ipv4') or []) or '-'} |\n")

    w("\n## Client net (DHCP) facts\n\nChoose static HA addresses outside the DHCP pool; the lease below shows the server, router and DNS.\n\n")
    for n, d in sorted(nodes.items()):
        c = d.get("connectivity") or {}
        leases = (d.get("dns_dhcp") or {}).get("dhcp_leases") or {}
        w(f"- **{n}**: default gateway `{c.get('default_gateway')}`, ping gw {c.get('ping_gateway')}, "
          f"dns {c.get('dns_lookup')}, internet {c.get('ping_1.1.1.1')}, https {c.get('https_archlinux')}\n")
        for p, txt in leases.items():
            w(f"  - lease `{p}`:\n\n    ```\n    " + txt.replace("\n", "\n    ") + "\n    ```\n")

    w("\n## L2 topology (from beacons)\n\n")
    gs = groups(nodes)
    if not gs:
        w("No beacons heard (L2 phase skipped, or windows did not overlap: rerun).\n")
    for g in gs:
        w(f"- {{ {', '.join(g)} }}\n")
    expected = {}
    for n, spec in rig.get("nodes", {}).items():
        for nic, net in spec["nics"].items():
            expected.setdefault(net, set()).add(f"{n}:{nic}")
    w("\nExpected membership (rig.json):\n\n")
    for net, members in sorted(expected.items()):
        got = [g for g in gs if members & set(g)]
        ok = len(got) == 1 and set(got[0]) == members
        w(f"- {net}: {{ {', '.join(sorted(members))} }} -> {'MATCH' if ok else 'DIFFERS'}\n")
    l2 = [n for n, d in nodes.items() if (d.get("l2") or {}).get("heard") is not None]
    if gs and len(l2) == len(rig.get("nodes", {})):
        shared = {net: m for net, m in expected.items() if len(m) > 1}
        a4 = all(len([g for g in gs if m & set(g)]) == 1 and set([g for g in gs if m & set(g)][0]) == m
                 for m in shared.values())
        w(f"\n**A4 isolation:** {'PASS' if a4 else 'FAIL'} (every shared net is one L2 group and no group spans two nets)\n")
    elif gs:
        w("\n**A4 isolation:** not decided; the beacon exchange is missing from some nodes\n")

    w("\n## Tools missing\n\n")
    for n, d in sorted(nodes.items()):
        m = sorted(t for t, p in ((d.get("software") or {}).get("tools") or {}).items() if not p)
        w(f"- **{n}**: {', '.join(m) or 'none'}\n")

    w("\n## Findings\n\n")
    for n, d in sorted(nodes.items()):
        for f in d.get("findings", []):
            w(f"- **{n}** `{f['level']}` {('**' + f['id'] + '** ') if f.get('id') else ''}{f['msg']}\n")
    ids = {}
    for n, d in nodes.items():
        for tid in {f.get("id") for f in d.get("findings", []) if f.get("id") and f["level"] in ("fail", "warn")}:
            ids.setdefault(tid, []).append(n)
    w("\n## Preflight (stage 0)\n\n| id | per-node result |\n|---|---|\n")
    for tid in ("A0", "A1", "A2", "A5", "A6", "A7"):
        w(f"| {tid} | {'FAIL/WARN on ' + ', '.join(sorted(ids[tid])) if tid in ids else 'ok'} |\n")
    w("| A3, A8 | not run by the inventory (A3 needs addresses, A8 is destructive) |\n")
    if a.compare:
        old = load(a.compare)
        w("\n## Drift since the earlier run\n\n")
        for n in sorted(set(nodes) | set(old)):
            if n not in old or n not in nodes:
                w(f"- **{n}**: only in the {'new' if n in nodes else 'earlier'} run\n")
                continue
            moved = rigjson.drift(old[n].get("fingerprint"), nodes[n].get("fingerprint"))
            w(f"- **{n}**: " + (f"changed: {', '.join(moved)}" if moved else "unchanged") + "\n")
    w("\n## Services of interest\n\n")
    for n, d in sorted(nodes.items()):
        u = ((d.get("services") or {}).get("units") or {})
        w(f"- **{n}**: " + (", ".join(f"{k}={v['active']}" for k, v in sorted(u.items())) or "none") + "\n")


if __name__ == "__main__":
    main()
