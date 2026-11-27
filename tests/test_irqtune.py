# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/irqtune.py: the `irq:` option of the performance phases (docs/ci/PROXMOX-TUNING.md, stage D)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import irqtune as I  # noqa: E402


@pytest.mark.parametrize("text,want", [
    ("phases: P Q", []),
    ("phases: P Q\nirq: base", []),
    ("irq: pin", ["pin"]),
    ("irq: pin rps", ["pin", "rps"]),
    ("irq: balance-off", ["balance-off"]),
    ("IRQ: Balance-On", ["balance-on"]),
])
def test_parse(text, want):
    assert I.parse(text) == want


@pytest.mark.parametrize("text", ["irq: spread", "irq: balance-on pin", "irq: balance-on balance-off"])
def test_parse_refuses(text):
    with pytest.raises(I.OptionError):
        I.parse(text)


@pytest.mark.parametrize("cpus,want", [([0], "1"), ([0, 1, 2, 3], "f"), ([3], "8"), ([32], "1,00000000"), (range(8), "ff")])
def test_cpumask(cpus, want):
    assert I.cpumask(cpus) == want


IRQS = {"40": {"name": "virtio2-input.0"}, "41": {"name": "virtio2-output.0"}, "42": {"name": "virtio2-input.1"},
        "43": {"name": "virtio2-output.1"}, "44": {"name": "virtio2-config"}, "50": {"name": "eth1-TxRx-0"}, "51": {"name": "eth1-TxRx-1"}}


def test_queue_irqs_virtio_and_combined():
    assert I.queue_irqs(IRQS, "lan0", "virtio2") == {0: {"rx": "40", "tx": "41"}, 1: {"rx": "42", "tx": "43"}}
    assert I.queue_irqs(IRQS, "eth1", "0000:01:00.0") == {0: {"rx": "50", "tx": "50"}, 1: {"rx": "51", "tx": "51"}}


def nics():
    return {"lan0": {"queues": I.queue_irqs(IRQS, "lan0", "virtio2"), "rx_queues": ["rx-0", "rx-1"], "tx_queues": ["tx-0", "tx-1"]}}


def test_plan_pin_puts_queue_i_on_cpu_i_and_stops_irqbalance():
    service, writes = I.plan(["pin"], nics(), 2)
    w = dict(writes)
    assert service == "stop"
    assert w["/proc/irq/40/smp_affinity_list"] == "0" and w["/proc/irq/41/smp_affinity_list"] == "0"
    assert w["/proc/irq/42/smp_affinity_list"] == "1" and w["/proc/irq/43/smp_affinity_list"] == "1"
    assert w["/sys/class/net/lan0/queues/tx-1/xps_cpus"] == "2"
    assert not any("rps_cpus" in p for p in w)


def test_plan_wraps_queues_over_fewer_cpus_and_rps_covers_all():
    service, writes = I.plan(["pin", "rps"], nics(), 1)
    w = dict(writes)
    assert w["/proc/irq/42/smp_affinity_list"] == "0"
    assert w["/sys/class/net/lan0/queues/rx-0/rps_cpus"] == "1"
    service, writes = I.plan(["rps"], nics(), 4)
    assert service is None and dict(writes)["/sys/class/net/lan0/queues/rx-1/rps_cpus"] == "f"


def test_plan_balance_only_touches_no_file():
    assert I.plan(["balance-on"], nics(), 4) == ("start", [])
    assert I.plan(["balance-off"], nics(), 4) == ("stop", [])
    assert I.plan([], nics(), 4) == (None, [])
