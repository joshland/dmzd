#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The rig's host names, one table (owner, 2026-11-17: the CI hosts were renamed rig<N>-<role> and every runner label now equals the host name).

The suites still speak in LOGICAL node names (hosta, hostb, hostc, cli1, cli2, cliw, clic, sa-a, sa-b, sa-cli, sa-isp, hosta-2 ...): the stories, the profiles, rig.json and the
test ids are written with them. The machines, the runner labels (`runs-on`), the journal host names and Loki's `host` label are the NEW names. This module converts.
tools/alloy-add.sh and tools/ci-setup.sh carry the same table in shell (tests/test_rig_names.py keeps the three equal).
"""

# logical name -> (new name = host name = runner label, role, topology)
NODES = {
    "hosta": ("rig1-hosta", "dut", "main"),
    "hostb": ("rig1-hostb", "dut", "main"),
    "hostc": ("rig2-host", "dut", "main"),
    "cli1": ("rig1-cli", "client", "main"),
    "cli3": ("rig1-cli2", "client", "main"),   # rig 1's second client (owner, 2026-12-11; split-ha, Q-HA-48)
    "cli2": ("rig2-cli", "client", "main"),
    "cliw": ("rig1-isp", "wan", "main"),
    "clic": ("rig2-isp", "wan", "main"),
    "sa-a": ("rig-sa-a", "dut", "shared-ha"),
    "sa-b": ("rig-sa-b", "dut", "shared-ha"),
    "sa-cli": ("rig-sa-cli", "client", "shared-ha"),
    "sa-isp": ("rig-sa-isp", "wan", "shared-ha"),
    "sa-isp2": ("rig-sa-isp2", "wan", "shared-ha"),   # the second ISP of phase MW (owner, 2026-12-19; docs/ci/RIG-NETWORK.md)
    "hosta-2": ("rig1b-hosta", "dut", "rig-1b"),
    "hostb-2": ("rig1b-hostb", "dut", "rig-1b"),
    "cli1-2": ("rig1b-cli", "client", "rig-1b"),
    "cliw-2": ("rig1b-isp", "wan", "rig-1b"),
    "fed-1a": ("rig-fedora-1a", "dut", "fedora"),
    "fed-1b": ("rig-fedora-1b", "dut", "fedora"),
    "fed-cli": ("rig-fedora-cli", "client", "fedora"),
    "fed-isp": ("rig-fedora-isp", "wan", "fedora"),
    "deb-a": ("rig-deb-a", "dut", "debian"),   # rig-deb (Debian 13, 2026-12-15, Q-PKG-9): the host name is the runner label
    "deb-b": ("rig-deb-b", "dut", "debian"),
    "deb-cli": ("rig-deb-cli", "client", "debian"),
    "deb-isp": ("rig-deb-isp", "wan", "debian"),
}
# NOTE: the Fedora runner labels are rig-fed-1a ... (docs/ci/RIG-NETWORK.md) while the host name in Loki is rig-fedora-1a: runner_label() here gives the Loki name; a Fedora suite must use the real runner label in runs-on.
FEDORA_HOSTNAMES = {"rig-fed-" + k: "fed-" + k for k in ("1a", "1b", "cli", "isp")}   # the machines' own hostnames are the runner labels rig-fed-*
NEW = {v[0]: k for k, v in NODES.items()}     # new name -> logical name


def runner_label(name):
    """The runner label (= host name) of a logical or already-new node name; an unknown name comes back unchanged."""
    name = FEDORA_HOSTNAMES.get(name, name)
    if name in NODES:
        return NODES[name][0]
    name = name.removeprefix("dmz-test").removeprefix("dmz-") if name not in NEW else name
    return NODES[name][0] if name in NODES else name


def logical(name):
    """The logical node name of a new or logical name (old dmz-test.../dmz-... host names too); unknown names come back unchanged."""
    name = FEDORA_HOSTNAMES.get(name, name)
    if name in NEW:
        return NEW[name]
    if name in NODES:
        return name
    for pre in ("dmz-test", "dmz-"):
        if name.startswith(pre) and name[len(pre):] in NODES:
            return name[len(pre):]
    return name
