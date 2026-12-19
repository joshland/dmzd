"""Short names for the rig phases (owner, 2026-12-03: "I keep looking them up, but I can never remember them").

The letters are history: they are in test ids (`X.S2S.http`), the spec, run logs and the SUITE file, and stay. A name is an alias that
`ci_run.py dispatch --suite "phases: ha vpn"` turns into the letters before the run starts, so nothing on the runners changes.
`ci_run.py phases` prints the table. Names are lowercase; letters stay uppercase; both may be mixed (`phases: ha C mesh`)."""
import re

# letter -> (name, what it is); the order is the order of docs/ci/testing-phases.md
PHASES = [
    ("A", "core", "standalone firewall, everything"),
    ("B", "ha", "HA pair failover (vip-ha)"),
    ("C", "vpn", "road warriors and site-to-site"),
    ("D", "deadman", "network loss, the dead-man timer"),
    ("E", "reboot", "a reboot comes back configured"),
    ("F", "soft", "planned failover under load (mesh)"),
    ("G", "hard", "violent failover under load (mesh)"),
    ("H", "bgpha", "BGP on the HA pair"),
    ("O", "bgp4", "four BGP peers in a routing zone"),
    ("WT", "witness", "the lease witness (rig SA)"),
    ("MW", "multiwan", "multi-WAN on one node (rig SA, rig-sa-isp2 the second ISP)"),
    ("I", "pair", "2.0.x features, first real-pair evidence"),
    ("SP", "split", "split-ha with published web servers (two clients)"),
    ("J", "webbs", "the webbs setup console"),
    ("K", "storm", "DHCP and DNS storm"),
    ("L", "ll", "link-local HA (rig SA)"),
    ("M", "mesh", "three-site WireGuard mesh"),
    ("N", "lan", "new features of 1.24+"),
    ("P", "perf", "speed, tunnel accounting on"),
    ("Q", "perfoff", "speed, tunnel accounting off"),
    ("R", "recover", "recovery without a reboot"),
    ("S", "soak", "torture and soak"),
    ("T", "single", "the single-node lane"),
    ("U", "vlan1", "VLAN on the single node"),
    ("V", "vlanha", "VLAN on the HA node"),
    ("W", "shared", "HA with one shared WAN port (rig SA)"),
    ("X", "xvpn", "cross-rig VPN through a failover"),
    ("Y", "bgp1", "BGP on the single node"),
    ("Z", "cold", "cold boots"),
    ("IP", "ipsec", "cross-rig IPsec site-to-site through a failover (the twin of X)"),
]
BY_NAME = {n: l for l, n, _ in PHASES}


def resolve_suite(text):
    """Replace names with letters in the `phases:` line and in `only <name>:` lines of a suite text (lines separated by newlines or `;`)."""
    if not text:
        return text
    out = []
    for part in re.split(r"([;\n])", text):
        low = part.strip().lower()
        if low.startswith("phases:"):
            head, _, rest = part.partition(":")
            part = head + ": " + " ".join(BY_NAME.get(t.lower(), t) for t in rest.split())
        elif low.startswith("only "):
            head, _, rest = part.partition(":")
            toks = head.split()
            if len(toks) == 2 and toks[1].lower() in BY_NAME:
                part = part[:len(part) - len(part.lstrip())] + toks[0] + " " + BY_NAME[toks[1].lower()] + ":" + rest
        out.append(part)
    return "".join(out)


def table():
    return "\n".join("%-3s %-8s %s" % (l, n, d) for l, n, d in PHASES)
