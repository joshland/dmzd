#!/usr/bin/env python3
"""Which rig the suites run on. Stdlib only.

The main rig is the default. A profile (DMZ_RIG_PROFILE=sa, the shared-ha rig) is a directory next to this file with its own
network.json. Its "roles" map the suites' logical node names (hosta, hostb, cli1, cliw: the names the stories are written for) to the
profile's node names, and its "labels" map the logical names to the runner labels, so phase W runs unchanged on sa-a, sa-b, sa-cli and sa-isp.
"""
import json
import os

import rignames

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
    """The runner label of a logical node name (hosta -> rig1-hosta; in a profile, through its `labels` first)."""
    profile = PROFILE if profile is None else profile
    logical = node if not profile else load_net(profile).get("labels", {}).get(node, node)
    return rignames.runner_label(logical)       # since 2026-11-17 the runner label is the new host name (rig1-hosta, rig2-isp, rig-sa-a ...)
