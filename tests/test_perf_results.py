# SPDX-License-Identifier: GPL-2.0-only
"""tools/perf_results.py writes a results file that tools/perf_compare.py reads back (docs/ci/PROXMOX-TUNING.md)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import perf_compare  # noqa: E402
import perf_results  # noqa: E402

LOG = """2026-11-27T10:00:00.1Z TEST P.sysctl.hosta PASS sysctl on hosta: family=base net.core.netdev_budget=600
2026-11-27T10:00:00.2Z TEST P.irq.hosta PASS hosta: irq: base (no change)
2026-11-27T10:00:01.0Z TEST P.shape.hosta PASS hosta: cpus=4 model=X irqbalance=inactive
2026-11-27T10:07:00.0Z TEST P.flow.cli1-cli2 PASS cli1 -> cli2: 1042 Mbit/s, 54.7 GB, 38042 retransmits (4 streams, tunnel accounting ON)
2026-11-27T10:07:00.0Z TEST P.flow.cli2-cli1 PASS cli2 -> cli1: 1000 Mbit/s, 52.5 GB, 100 retransmits (4 streams, tunnel accounting ON)
2026-11-27T10:07:01.0Z TEST P.cpu.hosta PASS hosta: CPU busy 78.1% over the window (4 vCPUs)
2026-11-27T10:07:01.0Z TEST P.percpu.hosta PASS hosta: busy/softirq/steal%/netrx: cpu0:90/60/1.0/10.0k | imbalance=1.20
2026-11-27T10:07:02.0Z TEST P.doctor.hosta FAIL dmzctl doctor on hosta: exit 2
"""


def test_results_file_round_trips_through_perf_compare(tmp_path):
    jobs = tmp_path / "run-884" / "jobs"
    jobs.mkdir(parents=True)
    (jobs / "01-p-hosta.log").write_text(LOG + LOG)           # a line printed twice counts once
    (jobs / "02-q-cli1.log").write_text("2026-11-27T10:20:00.0Z TEST Q.Q.flow.cli1-cli2 PASS [cli1] cli1 -> cli2: 900 Mbit/s, 4 GB, 7 retransmits\n")
    text = perf_results.render("884", "T0", "phases: P Q", perf_results.read(str(tmp_path / "run-884")))
    for want in ("# Run 884: T0", "Failed checks: P.doctor.hosta 01-p-hosta.log.", "| P | cli1-cli2 | 1042 | 38042 |",
                 "| P | **sum of six flows** | 2042 | 38142 |", "| P | hosta | 78.1 |", "- P.irq.hosta: irq: base (no change)",
                 "- P.shape.hosta: `cpus=4 model=X irqbalance=inactive`", "imbalance=1.20", "| Q | cli1-cli2 | 900 | 7 |"):
        assert want in text, text
    metrics, tuning, family = perf_compare.parse(text)
    assert family == "base"
    assert any(v[0] == 1042 for v in metrics.values())
