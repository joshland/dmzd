#!/usr/bin/env python3
"""Write docs/dev/DEPENDENCIES.md from packaging/deps.tsv (the one place the dependencies are listed).

  tools/gen-deps.py            rewrite docs/dev/DEPENDENCIES.md
  tools/gen-deps.py --check    exit 1 when the file is not up to date (run by make check through a test)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
TSV = os.path.join(ROOT, "packaging", "deps.tsv")
OUT = os.path.join(ROOT, "docs", "dev", "DEPENDENCIES.md")
DISTROS = ["Arch", "Debian", "Ubuntu", "Fedora", "CentOS"]
TIERS = [
    ("core", "Always needed", "The plan installs these whatever the configuration (the sysctl and firewall renderers), and dmzctl and the apply engine call them."),
    ("dhcp", "DHCP (`lan.dhcp.enabled`)", ""),
    ("dns", "DNS (`lan.dns.enabled`)", ""),
    ("ha", "High availability (`ha.enabled`)", ""),
    ("ha-ipv6", "HA with IPv6 router advertisements", ""),
    ("ha-shared-wan", "Single-IP HA (`ha.wan.shared`)", "One WAN MAC and one DHCP address for the pair."),
    ("routing", "Routing (`wan.mode: bird`, `lan.mode: bird`, a peer with `routing: bird`)", ""),
    ("vpn", "VPN", ""),
    ("diag", "Diagnostics (the dmzd-diag meta package)", "Nothing of dmzd needs these; `dmzctl diag` collects more with them and a remote session has what it needs."),
    ("build", "Building dmzd", ""),
    ("test", "Testing dmzd", "Every test that needs these skips without them."),
]


def rows():
    out = []
    with open(TSV) as fh:
        for ln in fh:
            if ln.startswith("#") or not ln.strip():
                continue
            f = ln.rstrip("\n").split("\t")
            f += [""] * (8 - len(f))
            out.append(f[:8])
    return out


def render():
    r = rows()
    md = ["# Dependencies", "",
          "Generated from [packaging/deps.tsv](../../packaging/deps.tsv) by `tools/gen-deps.py`; edit the table there. The package names are what the distribution calls",
          "them; a name followed by `?` is not verified against the repository yet (`packaging/check-deps.sh` in the build containers says which names do not resolve).",
          "",
          "dmzd itself is one static Go binary set (`dmzd`, `dmzctl`, `dmz-client`, `dmz-setup`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`): no libc, no Python at run time.",
          "What it needs on the box are the tools it runs and the daemons it configures. The apply engine installs the feature packages itself when the plan needs them",
          "(R-APPLY-43), on Arch and Fedora (Q-FED-1); the other distributions are the decision Q-PKG-1. The packages below make a box ready before the first apply.", ""]
    for tier, title, note in TIERS:
        rs = [x for x in r if x[0] == tier]
        if not rs:
            continue
        md += [f"## {title}", ""]
        if note:
            md += [note, ""]
        md += ["| Needed for | " + " | ".join(DISTROS) + " | Notes |", "|---|" + "---|" * len(DISTROS) + "---|"]
        for x in rs:
            names = [(" ".join(f"`{p}`" for p in n.split()) if n and n != "-" else "-") for n in x[2:7]]
            md.append(f"| {x[1]} | " + " | ".join(names) + f" | {x[7]} |")
        md.append("")
    md += ["## Package sets", "",
           "- **dmzd** (every package format): the *Always needed* tier.",
           "- **dmzd-features**: a meta package that depends on dmzd and every feature tier except build and test (DHCP, DNS, HA, HA with IPv6, single-IP HA, routing, VPN tools).",
           "  Install it for a box that may use any mode; install only dmzd and let the first apply add what the configuration needs.",
           "- **dmzd-diag**: a meta package that depends on dmzd-tools and the *Diagnostics* tier: every tool a diagnosis may want. No files; nothing runs.",
           "- Build and test dependencies are for the containers and for developers, never for the installed package.", ""]
    return "\n".join(md)


def main():
    text = render()
    if "--check" in sys.argv:
        try:
            cur = open(OUT).read()
        except OSError:
            cur = ""
        if cur != text:
            print("docs/dev/DEPENDENCIES.md is out of date: run tools/gen-deps.py", file=sys.stderr)
            return 1
        return 0
    with open(OUT, "w") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
