# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/nodeshape.py: the parsers and the window arithmetic of the performance phases' shape capture (docs/ci/PROXMOX-TUNING.md)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import nodeshape as N  # noqa: E402

STAT0 = "cpu  10 0 10 100 0 0 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0 0 0\ncpu1 100 0 100 800 0 0 0 0 0 0\nintr 1\n"
STAT1 = "cpu  10 0 10 100 0 0 0 0 0 0\ncpu0 150 0 150 820 0 0 280 100 0 0\ncpu1 110 0 110 960 0 0 20 0 0 0\nintr 1\n"
SOFT0 = "                    CPU0       CPU1\n          HI:          0          0\n      NET_TX:         10         10\n      NET_RX:       1000       1000\n"
SOFT1 = "                    CPU0       CPU1\n          HI:          0          0\n      NET_TX:         20         10\n      NET_RX:      11000       2000\n"
NET0 = "00000010 00000000 00000001 0 0 0 0 0 0 0 0 0 00000000\n00000010 00000000 00000000 0 0 0 0 0 0 0 0 0 00000001\n"
NET1 = "00000020 00000003 00000005 0 0 0 0 0 0 0 0 0 00000000\n00000020 00000001 00000000 0 0 0 0 0 0 0 0 0 00000001\n"
IRQ0 = ("           CPU0       CPU1\n"
        " 29:          0          0  PCI-MSIX-0000:06:08.0    1-edge      virtio1-input.0\n"
        " 30:          0          0  PCI-MSIX-0000:06:08.0    2-edge      virtio1-output.0\n"
        " 31:          5          5  PCI-MSIX-0000:06:09.0    1-edge      virtio2-input.0\n"
        "NMI:          0          0   Non-maskable interrupts\n")
IRQ1 = ("           CPU0       CPU1\n"
        " 29:       9000       1000  PCI-MSIX-0000:06:08.0    1-edge      virtio1-input.0\n"
        " 30:          0          0  PCI-MSIX-0000:06:08.0    2-edge      virtio1-output.0\n"
        " 31:          5          5  PCI-MSIX-0000:06:09.0    1-edge      virtio2-input.0\n"
        "NMI:          0          0   Non-maskable interrupts\n")


def snap(stat, soft, net, irq, pat):
    return {"stat": N.parse_stat(stat), "softirqs": N.parse_softirqs(soft), "softnet": N.parse_softnet(net), "irqs": N.parse_interrupts(irq, pat)}


def test_parsers_read_the_proc_formats():
    cases = [
        (N.parse_stat(STAT0)["cpu1"]["idle"], 800),
        ("cpu" in N.parse_stat(STAT0), False),
        (N.parse_softirqs(SOFT1)["NET_RX"], [11000, 2000]),
        (N.parse_softnet(NET1)[0], (0x20, 3, 5)),
        (N.parse_softnet(NET1)[1], (0x20, 1, 0)),
        (sorted(v["name"] for v in N.parse_interrupts(IRQ0, N.nic_irq_pattern({"lan0": "virtio1"})).values()), ["virtio1-input.0", "virtio1-output.0"]),
        (N.parse_interrupts(IRQ0, N.nic_irq_pattern({"eth0": "0000:01:00.0"})), {}),
        (len(N.parse_interrupts(IRQ0)), 3),
    ]
    for got, want in cases:
        assert got == want


def test_window_shows_steal_softirq_and_the_queue_cpu():
    pat = N.nic_irq_pattern({"lan0": "virtio1", "wan0": "virtio2"})
    d = N.delta(snap(STAT0, SOFT0, NET0, IRQ0, pat), snap(STAT1, SOFT1, NET1, IRQ1, pat), 10)
    c0, c1 = d["cpu"][0], d["cpu"][1]
    assert round(c0["busy"]) == 96 and round(c0["softirq"]) == 56 and round(c0["steal"]) == 20
    assert round(c1["busy"]) == 20 and c1["steal"] == 0
    assert c0["net_rx_s"] == 1000 and c1["net_rx_s"] == 100
    assert d["drops"] == 4 and d["squeeze"] == 4
    assert set(d["irqs"]) == {"virtio1-input.0"}                       # an idle queue is left out
    q = d["irqs"]["virtio1-input.0"]
    assert q["top_cpu"] == 0 and round(q["top_share"]) == 90 and q["rate"] == 1000
    assert round(N.imbalance(d["cpu"]), 2) == 1.70                     # 56 % against a mean of 33 %
    line = N.percpu_line(d)
    for want in ("cpu0:96/56/20.0/1.0k", "steal_max=20.0", "drops=4", "virtio1-input.0>cpu0(90%,1.0k/s)"):
        assert want in line, line


def test_shape_line_names_every_nic_and_its_irqs():
    s = {"cpus": 4, "model": "AMD EPYC 7302", "numa_nodes": 1, "clocksource": "kvm-clock", "irqbalance": "inactive", "nics": {
        "lan0": {"driver": "virtio_net", "channels": {"combined": 4, "max": 4}, "mtu": "1500", "rps": "0", "xps": "1,2,4,8",
                 "irq_affinity": {"virtio1-input.0": "0", "virtio1-input.1": "1"}}}}
    line = N.shape_line(s)
    for want in ("cpus=4", "model=AMD_EPYC_7302", "clock=kvm-clock", "irqbalance=inactive", "lan0[virtio_net q=4/4", "irq=virtio1-input.0>0;virtio1-input.1>1]"):
        assert want in line, line
