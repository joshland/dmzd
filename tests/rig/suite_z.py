#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase Z: the cold boots (B1 the standby reboots, B2 the primary reboots with its peer dark). The barrier part is suite_r.blocks_z(); the jobs after the
reboots are `suite.py boot-*` (suite_r.cmd_boot). REBOOTS nodes: dispatch only after the owner's go (docs/ci/RIG-CAMPAIGN-2026-11.md stage 4b)."""
import suite_r

PARTNERS = suite_r.PARTNERS


def blocks():
    return suite_r.blocks_z()
