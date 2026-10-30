#!/usr/bin/env python3
"""Which rig the suites run on. Stdlib only.

The main rig is the default. A profile (DMZ_RIG_PROFILE=sa, the shared-ha rig) is a directory next to this file with its own
network.json. Its "roles" map the suites' logical node names (hosta, hostb, cli1, cliw: the names the stories are written for) to the
profile's node names, and its "labels" map the logical names to the runner labels, so phase W runs unchanged on sa-a, sa-b, sa-cli and sa-isp.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.environ.get("DMZ_RIG_PROFILE", "")


def load_net(profile=None):
    """-> network.json of the profile, its nodes keyed by the logical names (a profile without roles keeps its own keys)."""
    profile = PROFILE if profile is None else profile
    path = os.path.join(HERE, profile, "network.json") if profile else os.path.join(HERE, "network.json")
    with open(path) as fh:
        net = json.load(fh)
    for logical, real in net.get("roles", {}).items():
        net["nodes"][logical] = net["nodes"][real]
    return net


def label(node, profile=None):
    """The runner label of a logical node name."""
    profile = PROFILE if profile is None else profile
    if not profile:
        return node
    return load_net(profile).get("labels", {}).get(node, node)
