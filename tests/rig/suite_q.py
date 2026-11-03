#!/usr/bin/env python3
"""Phase Q: the standard performance test with the tunnel accounting OFF (suite_perf.py)."""
import os

os.environ["MESH_ACCOUNTING"] = "off"       # before mesh.py is imported (the configs read it)

import suite_perf  # noqa: E402


PARTNERS = suite_perf.PARTNERS


def blocks():
    return suite_perf.blocks_for("Q")


def cleanup(node, t):
    return suite_perf.cleanup(node, t)
