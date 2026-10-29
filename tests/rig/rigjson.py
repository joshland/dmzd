"""Result transport for the rig collector: a JSON document as short, checksummed log lines.

Runner job logs are the only channel that is always there (no artifact support needed), so the
collector prints its result as

    RIGJSON|<node>|<seq>/<total>|<crc32 hex>|<chunk>

where the chunks, joined in order, are base64(zlib(compact JSON)). Every line carries the crc32 of
its chunk, so a damaged or missing line is detected and named instead of silently corrupting the
document. The lines may be preceded by anything (timestamps added by the log viewer); decode
searches for the marker.

Stdlib only.
"""
import base64
import hashlib
import json
import re
import zlib

CHUNK = 160
LINE_RE = re.compile(r"RIGJSON\|([A-Za-z0-9_.-]+)\|(\d+)/(\d+)\|([0-9a-f]{8})\|([A-Za-z0-9+/=]*)")


def encode(node, data):
    """-> list of RIGJSON lines for `data`."""
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()
    b64 = base64.b64encode(zlib.compress(raw, 9)).decode()
    parts = [b64[i:i + CHUNK] for i in range(0, len(b64), CHUNK)] or [""]
    return [f"RIGJSON|{node}|{i}/{len(parts)}|{zlib.crc32(p.encode()):08x}|{p}"
            for i, p in enumerate(parts, 1)]


def decode(text):
    """-> {node: (data or None, [problems])} for every node found in `text`."""
    found = {}
    problems = {}
    for m in LINE_RE.finditer(text):
        node, seq, total, crc, chunk = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4), m.group(5)
        bad = problems.setdefault(node, [])
        if f"{zlib.crc32(chunk.encode()):08x}" != crc:
            bad.append(f"line {seq}/{total}: checksum mismatch")
            continue
        doc = found.setdefault(node, {"total": total, "chunks": {}})
        if doc["total"] != total:
            bad.append(f"line {seq}/{total}: total differs from {doc['total']} (two documents mixed?)")
            continue
        if seq in doc["chunks"] and doc["chunks"][seq] != chunk:
            bad.append(f"line {seq}/{total}: duplicate with different content")
            continue
        doc["chunks"][seq] = chunk
    out = {}
    for node, doc in found.items():
        bad = problems[node]
        missing = [i for i in range(1, doc["total"] + 1) if i not in doc["chunks"]]
        if missing:
            bad.append(f"missing lines: {', '.join(map(str, missing[:20]))}{' ...' if len(missing) > 20 else ''}"
                       f" of {doc['total']}")
            out[node] = (None, bad)
            continue
        try:
            raw = zlib.decompress(base64.b64decode("".join(doc["chunks"][i] for i in range(1, doc["total"] + 1))))
            out[node] = (json.loads(raw), bad)
        except (ValueError, zlib.error) as ex:
            out[node] = (None, bad + [f"undecodable: {ex}"])
    for node, bad in problems.items():
        if node not in out:
            out[node] = (None, bad)
    return out


# Parts of the result that describe the node, not the moment. A repeated run on an unchanged node
# must give the same fingerprint; a different one names the section that moved.
def _stable(data):
    g = data.get
    nics = {n: {k: i.get(k) for k in ("mac", "kind", "driver", "pci", "mtu", "master")}
            for n, i in (g("nics") or {}).items()}
    ident = {k: (g("identity") or {}).get(k) for k in ("node", "os", "os_id", "kernel", "arch", "machine_id_hash", "virt")}
    hw = {k: (g("hardware") or {}).get(k) for k in ("cpus", "cpu_model", "mem_mb", "dmi_product", "dmi_vendor")}
    sw = g("software") or {}
    kern = g("kernel") or {}
    return {
        "identity": ident, "hardware": hw, "nics": nics,
        "software": {"tools": sw.get("tools"), "packages": sw.get("packages"),
                     "python_modules": sw.get("python_modules"), "dmz_installed": sw.get("dmz_installed")},
        "kernel": {"modules": kern.get("modules"), "sysctl": kern.get("sysctl"), "cmdline": kern.get("cmdline")},
        "services": (g("services") or {}).get("units"),
        "firewall": {"tables": (g("firewall") or {}).get("nft_tables")},
        "findings": sorted((f.get("id") or "-", f["level"], f["msg"]) for f in g("findings") or []),
    }


def _h(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:12]


def fingerprint(data):
    """-> {"id": 12 hex, "parts": {section: 12 hex}}. Excludes times, uptime, leases, DHCP addresses."""
    parts = {k: _h(v) for k, v in _stable(data).items()}
    return {"id": _h(parts), "parts": parts}


def drift(a, b):
    """Sections whose fingerprint differs between two fingerprint dicts."""
    pa, pb = (a or {}).get("parts", {}), (b or {}).get("parts", {})
    return sorted(k for k in set(pa) | set(pb) if pa.get(k) != pb.get(k))
