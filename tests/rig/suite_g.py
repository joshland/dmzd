#!/usr/bin/env python3
"""Phase G: the violent failover (kill -9 of dmzd on each HA master, then a forced reboot of the master). The whole of phase F, with the failover
blocks in their violent form (suite_f.py)."""
import suite_f


PARTNERS = suite_f.PARTNERS


def blocks():
    return suite_f.blocks_for("G")


def cleanup(node, t):
    return suite_f.cleanup(node, t)
