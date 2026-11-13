"""MTU inventory check (owner, 2026-11-13: "Let's fix all MTU's for all nodes to 1500 max."). Stdlib only.

over_limit(nics) -> [(nic, mtu)] for every non-lo link above LIMIT; warn_lines(node, nics) -> printable WARN lines.
Used by collect_node.py (rig-inventory prints them, never fails on them). Tunnel devices the DUT creates below 1500 are fine;
anything above 1500 is the hypervisor default (9100) leaking through: run rig-network (rig-sa-network, ...) to fix it.
"""
LIMIT = 1500


def over_limit(nics, limit=LIMIT):
    """nics: {name: {"mtu": int|None, ...}} as collect_node's `nics` section."""
    out = []
    for name, info in sorted((nics or {}).items()):
        if name == "lo":
            continue
        mtu = (info or {}).get("mtu")
        if isinstance(mtu, int) and mtu > limit:
            out.append((name, mtu))
    return out


def warn_lines(node, nics, limit=LIMIT):
    return [f"WARN mtu {node}: {n} has MTU {m}, above {limit} (owner decision 2026-11-13: 1500 max)" for n, m in over_limit(nics, limit)]
