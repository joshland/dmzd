#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Evidence windows (Q-DIAG-2): bounded, tagged packet captures around a change, so a leak or wrong mangling is on record, not only a counter.

A probe is one bounded `tcpdump` on one interface: a LEAK filter (traffic that must not be there) and, when it can be given, a CONTROL filter (traffic that must
be there, so a capture that saw nothing because it was blind is not read as clean). A window starts the captures, runs the caller's change, stops them, and writes
to the node's journal under the identifier `dmz-evidence` (Loki has the journal): a `begin` line, one `packet` line per captured packet with its capture time, and
one `verdict` line per probe, all `key=value`. The verdict is `clean` (no leak, control seen), `leak`, or `blind` (no leak, but the control was not seen).

    with evidence.window(t, run="1380", block="N10", node="hostb", probes=[evidence.Probe("lan-wan-src", "ens19", "ip src 100.64.77.10", control="ip src 192.168.17.3")]) as w:
        ... the change or the probe traffic ...
    w.verdicts   {probe name: verdict}; w.record(t, "N10.standby-internet-evidence") writes one rig result per probe

The judges and the command builders are plain functions (tests/test_rig_suite.py PhaseN). Captures are bounded by packet count (MAX_PACKETS) and seconds (MAX_SECONDS),
with a short snaplen, whatever the caller asks for.
"""
import contextlib
import re
import shlex
import time
from dataclasses import dataclass

import suitelib as L

TAG = "dmz-evidence"
MAX_PACKETS = 200
MAX_SECONDS = 120
SNAPLEN = 128


@dataclass(frozen=True)
class Probe:
    name: str                  # short, no spaces: it is a field value and part of a rig test id
    iface: str                 # the interface the probe watches
    leak: str                  # BPF filter of the traffic that must not appear
    control: str = ""          # BPF filter of traffic that must appear while the window is open; empty: the probe cannot tell blind from clean
    direction: str = "out"     # tcpdump -Q: in, out or inout
    trace: bool = False        # a trace shows where a flow goes (no judgement): `leak` is the filter of the traffic to show, the verdict is `trace`
    packets: int = 50
    seconds: int = 30


def clamp(n, top):
    return max(1, min(int(n), top))


def capture_cmd(p, which, path):
    """The shell command of one capture ("leak" or "control"): bounded, numeric, written to path, running in the background. `-l` keeps lines whole, `-tt` gives epoch
    seconds."""
    flt = p.leak if which == "leak" else p.control
    return (f"timeout {clamp(p.seconds, MAX_SECONDS)} tcpdump -n -l -tt -s {SNAPLEN} -Q {p.direction} -i {shlex.quote(p.iface)} -c {clamp(p.packets, MAX_PACKETS)} "
            f"{shlex.quote(flt)} >{shlex.quote(path)} 2>/dev/null &")


def packet_lines(text):
    """The packet lines of a `tcpdump -n -tt` output: those that start with an epoch time (the header lines of tcpdump do not)."""
    return [ln.strip() for ln in (text or "").splitlines() if re.match(r"^\d{9,}\.\d+ ", ln)]


def verdict(leaked, controlled, has_control):
    """leak: the leak filter matched; blind: it did not, but the control filter was given and did not match either; clean: no leak and the control was seen (or none was asked for)."""
    if leaked:
        return "leak"
    if has_control and not controlled:
        return "blind"
    return "clean"


def kv(**f):
    """One journal line of key=value fields; a value with a space is quoted."""
    out = []
    for k, v in f.items():
        s = str(v)
        out.append(f'{k}="{s}"' if re.search(r"[\s\"]", s) else f"{k}={s}")
    return " ".join(out)


def journal_cmd(line):
    return f"logger -t {TAG} {shlex.quote(line)}"


class Window:
    def __init__(self, run, block, node, probes):
        self.run, self.block, self.node, self.probes = run, block, node, list(probes)
        self.verdicts = {}
        self.counts = {}
        self.firsts = {}
        self.id = f"{block}-{int(time.time())}"

    def path(self, p, which):
        return f"/tmp/{TAG}-{self.id}-{p.name}.{which}"

    def log(self, **f):
        L.sh(journal_cmd(kv(run=self.run, block=self.block, node=self.node, **f)))

    def start(self):
        for p in self.probes:
            self.log(event="begin", probe=p.name, iface=p.iface, leak=p.leak, control=p.control or "none", direction=p.direction)
            L.sh(capture_cmd(p, "leak", self.path(p, "leak")))
            if p.control:
                L.sh(capture_cmd(p, "control", self.path(p, "control")))
        time.sleep(1.0)  # tcpdump has opened its socket

    def stop(self, settle=1.5):
        time.sleep(settle)  # the last packets reach the capture
        for p in self.probes:
            pat = f"{TAG}-{self.id}-{p.name}"
            L.sh(f"pkill -f {shlex.quote('[' + pat[0] + ']' + pat[1:])} 2>/dev/null; true")  # the bracket keeps pkill from matching its own shell
            leak = packet_lines(L.sh(f"cat {shlex.quote(self.path(p, 'leak'))} 2>/dev/null")[1])
            ctl = packet_lines(L.sh(f"cat {shlex.quote(self.path(p, 'control'))} 2>/dev/null")[1]) if p.control else []
            self.firsts[p.name] = leak[0][:140] if leak else ""
            for ln in leak[:10]:
                self.log(event="packet", probe=p.name, iface=p.iface, kind="trace" if p.trace else "leak", pkt=ln)
            for ln in ctl[:2]:
                self.log(event="packet", probe=p.name, iface=p.iface, kind="control", pkt=ln)
            v = "trace" if p.trace else verdict(bool(leak), bool(ctl), bool(p.control))
            self.verdicts[p.name] = v
            self.counts[p.name] = (len(leak), len(ctl))
            self.log(event="verdict", probe=p.name, iface=p.iface, matched=len(leak), control=len(ctl), verdict=v)
            L.sh(f"rm -f {shlex.quote(self.path(p, 'leak'))} {shlex.quote(self.path(p, 'control'))}")

    def record(self, t, tid_prefix):
        """One rig result per probe: PASS only for `clean`; `blind` fails too (the capture proves nothing). A trace is not a judgement: SKIP, with what it saw."""
        for p in self.probes:
            v = self.verdicts.get(p.name, "blind")
            n, c = self.counts.get(p.name, (0, 0))
            if p.trace:
                t.rec(f"{tid_prefix}.{p.name}", "SKIP", f"trace on {p.iface} ({p.direction}) {p.leak!r}: {n} packets {self.firsts.get(p.name, '')}")
                continue
            t.rec(f"{tid_prefix}.{p.name}", "PASS" if v == "clean" else "FAIL",
                  f"evidence on {p.iface} ({p.direction}): {v}; leak filter {p.leak!r} matched {n}, control {p.control or 'none'!r} matched {c}")


@contextlib.contextmanager
def window(t, run, block, node, probes):
    """Start the probes, yield the Window, then stop them and journal the verdicts, whatever the caller's block did."""
    w = Window(run, block, node, probes)
    w.start()
    try:
        yield w
    finally:
        w.stop()
