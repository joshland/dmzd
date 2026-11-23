# SPDX-License-Identifier: GPL-2.0-only
"""The timing line of the boot and fallback phases (R and Z; docs/ci/TESTING.md "Boot and fallback timing"). Stdlib only, pure except emit().

Two forms of every measurement, from one function:

  console  `TIMING <phase>.<id> <node> <seconds>`                       in the job log (tools/timing_report.py reads it from a fetched run)
  journal  `phase=Z id=B1.keepalived node=hostb run=321 sha=1a2b3c4d seconds=12.34 milestone=keepalived boot_id=<id>`
           written with `logger -t rig-timing` (syslog identifier `rig-timing`): the node ships its journal to Loki, so the numbers outlive a job log
           that a reboot lost (tools/loki.py, tools/timing_report.py --loki).

A value with a space would break the key=value form: it is written with `_` in its place.
"""
import os
import re
import subprocess

TAG = "rig-timing"
KEYS = ("phase", "id", "node", "run", "sha", "seconds", "milestone", "boot_id")
CONSOLE = re.compile(r"^TIMING (\S+?)\.(\S+) (\S+) (-?\d+(?:\.\d+)?)\s*$")
PAIR = re.compile(r"(\w+)=(\S*)")


def clean(v):
    return re.sub(r"\s+", "_", str(v).strip()) or "-"


def run_number():
    return os.environ.get("GITHUB_RUN_NUMBER") or "unknown"


def short_sha():
    sha = os.environ.get("GITHUB_SHA") or ""
    return sha[:8] if sha else "unknown"


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as fh:
            return fh.read().strip()
    except OSError:
        return "unknown"


def journal_line(phase, tid, node, seconds, milestone="", run=None, sha=None, boot=None):
    """The key=value line of the journal. Order is fixed (KEYS); `seconds` has two decimals."""
    vals = {"phase": phase, "id": tid, "node": node, "run": run or run_number(), "sha": sha or short_sha(),
            "seconds": f"{float(seconds):.2f}", "milestone": milestone or tid.split(".")[-1], "boot_id": boot or boot_id()}
    return " ".join(f"{k}={clean(vals[k])}" for k in KEYS)


def console_line(phase, tid, node, seconds):
    return f"TIMING {clean(phase)}.{clean(tid)} {clean(node)} {float(seconds):.1f}"


def parse_journal(text):
    """A journal line (with or without a syslog prefix) -> dict of KEYS (seconds as a float), or None when it is not a rig-timing line."""
    pairs = dict(PAIR.findall(text or ""))
    if not all(k in pairs for k in ("phase", "id", "node", "seconds")):
        return None
    try:
        pairs["seconds"] = float(pairs["seconds"])
    except ValueError:
        return None
    for k in KEYS:
        pairs.setdefault(k, "")
    return {k: pairs[k] for k in KEYS}


def parse_console(line):
    """`TIMING Z.B1.keepalived hostb 12.3` -> {phase, id, node, seconds}; None for any other line. The phase is the text before the first dot."""
    m = CONSOLE.match(line.strip())
    if not m:
        return None
    return {"phase": m.group(1), "id": m.group(2), "node": m.group(3), "seconds": float(m.group(4))}


def to_journal(logger_argv=("logger", "-t", TAG), line=""):
    try:
        subprocess.run(list(logger_argv), input=line + "\n", text=True, timeout=10, capture_output=True)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def emit(phase, tid, node, seconds, milestone="", console=True, run=None, sha=None, boot=None, journal=True):
    """Print the console line and write the journal line; returns the journal line (so a test or a caller can keep it)."""
    if console:
        print(console_line(phase, tid, node, seconds), flush=True)
    line = journal_line(phase, tid, node, seconds, milestone, run=run, sha=sha, boot=boot)
    if journal:
        to_journal(line=line)
    return line
