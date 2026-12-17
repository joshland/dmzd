#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the stages of docs/ci/RIG-CAMPAIGN-2026-11.md one after the other, read each run, and stop at the first failure.

  campaign.py plan                         the steps, in order, with their lanes
  campaign.py run [--from ID] [--only ID,ID] [--owner-notified ID,ID] [--out DIR]
  campaign.py summary RUN [--out DIR]      fetch one run's logs and print the counts, the FAIL lines and the footprint lines

What it replaces (docs/ci/TEST-STREAMLINING-NOTES.md items 3, 10): a hand-written chain of wait-for-CI, dispatch, parse the run id, wait, fetch,
grep. A dispatch that the rig refuses as busy is retried every minute (the busy check is per rig now: ci.yml never counts, and a run on
rig-sa does not block one on rig-1). Steps on different rigs run side by side; steps that use both run alone.

The two stages that need the owner told in the conversation first (4: the hostb reboot, 8: the soak) are refused unless their id is named in
--owner-notified: that flag is how the lead says "I told the owner". Credentials are read by ci_run.py and ci_logs.py; nothing here prints one.
Exit 0 when every step passed, 1 when one failed (a step's FAIL lines are in OUT/<id>.summary.txt), 3 for a refused notice, 4 for usage.
"""
import argparse
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.realpath(os.path.join(HERE, "..", ".."))
CI_RUN = os.path.join(HERE, "ci_run.py")
CI_LOGS = os.path.join(HERE, "ci_logs.py")

# (id, workflow, suite, lane, needs the owner told first, what it is)
STEPS = [
    ("1", "rig-suite.yml", "phases: A B C D V; he: off", "rig", False, "regression of the core (single and vip-ha, clients, firewall, NAT, DHCP, DNS, VLAN, VPN, rollback timer)"),
    ("2a", "rig-suite.yml", "phases: B", "rig", False, "HA pair: failover, Kea hot standby, session survival"),
    ("2b", "rig-sa-suite.yml", "phases: W L; he: off", "sa", False, "shared-WAN HA and link-local HA"),
    ("3", "rig-suite.yml", "phases: N; he: off", "rig", False, "the new features on vip-ha and single"),
    ("3sa", "rig-sa-suite.yml", "phases: N; he: off", "sa", False, "the new features on shared-ha"),
    ("4", "rig-suite.yml", "phases: E", "rig", True, "reboot recovery: hostb reboots (about 15 minutes)"),
    ("5a", "rig-suite.yml", "phases: C", "rig", False, "VPN: road warriors and site-to-site"),
    ("5b", "rig-mesh-suite.yml", "phases: M; he: off", "both", False, "the WireGuard mesh"),
    ("5c", "rig-xrig-suite.yml", "", "both", False, "cross-rig tunnel, road warrior, failover under probes"),
    ("6", "rig-failover-suite.yml", "", "both", False, "failover under traffic (F manual, G violent)"),
    ("7", "rig-perf-suite.yml", "", "both", False, "performance (P and Q)"),
    ("9i", "rig-suite.yml", "phases: I; he: off", "rig", False, "2.0.x features on the vip pair: NAT-leak guard, pair CA, DHCP to the VIP, ha sync push, local_ports, LLDP"),
    ("9wtsa", "rig-sa-suite.yml", "phases: WT; he: off", "sa", False, "the lease witness on sa-cli: running, both nodes reach it (WT1); WT2..WT7 are TODO skips until the owner's answers"),
    ("9isa", "rig-sa-suite.yml", "phases: I; he: off", "sa", False, "the same on the shared-ha pair (no overlay-link blocks)"),
    ("8", "rig-suite.yml", "phases: S; stress: vip; minutes: 120; failovers: on", "rig", True, "soak and torture (about 2.5 hours)"),
]

# Jobs that fail by design (stage 6: the violent kill of the active node, run 190): the node reboots under the runner, and the failed job is what starts the verify job (suite_e.py, genwf.py).
# Phase Z reboots from its last step too: the standby (B1) and then the primary (z2-arm).
EXPECTED_FAILED_JOBS = {"4": {"e-reboot"}, "6": {"g-hosta", "g-sa-a"}, "z": {"z-hostb", "z2-arm"}, "zsa": {"z-hostb", "z2-arm"}}
INDEX_ROW = re.compile(r"^\|\s*\d+\s*\|\s*(\S+)\s*\|\s*failure\s*\|", re.M)

RUN_RE = re.compile(r"run (\d+) \(id \d+\), (\d+) jobs")
TEST_RE = re.compile(r" TEST (\S+) (PASS|FAIL|SKIP)\b(.*)")


def say(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def sh(argv, timeout=None):
    env = dict(os.environ, DMZ_CI_REPO=os.environ.get("DMZ_CI_REPO", "Firewallers/dmzd"))
    p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, env=env, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def dispatch(workflow, suite, retry_minutes=45):
    """-> (run, jobs). Retries while the rig is busy (exit 3 with 'busy' in the text)."""
    argv = [sys.executable, "-u", CI_RUN, "dispatch", workflow] + (["--suite", suite] if suite else [])
    end = time.time() + retry_minutes * 60
    while True:
        rc, out = sh(argv)
        m = RUN_RE.search(out)
        if rc == 0 and m:
            return int(m.group(1)), int(m.group(2))
        if rc == 3 and "busy" in out and time.time() < end:
            time.sleep(60)
            continue
        raise RuntimeError(f"dispatch of {workflow} failed (exit {rc}): {out.strip()[-300:]}")


def wait(run, jobs):
    """ci_run.py wait exits 2 on its own timeout; repeat until it is anything else."""
    while True:
        rc, _ = sh([sys.executable, "-u", CI_RUN, "wait", str(run), "--jobs", str(jobs), "--timeout", "540"])
        if rc != 2:
            return rc


def summarise(run, out_dir):
    """Fetch a run's logs and return (text, counts, fails)."""
    dest = os.path.join(out_dir, f"r{run}")
    sh([sys.executable, CI_LOGS, "fetch", str(run), "--out", dest])
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    fails, foot = {}, []
    for dp, _, fs in os.walk(dest):
        if os.path.basename(dp) != "jobs":
            continue
        for f in sorted(fs):
            with open(os.path.join(dp, f), errors="replace") as fh:
                for ln in fh:
                    m = TEST_RE.search(ln)
                    if not m:
                        continue
                    counts[m.group(2)] += 1
                    if m.group(2) == "FAIL":
                        fails.setdefault(m.group(1) + m.group(3)[:200], f)
                    elif "names-footprint" in m.group(1) and m.group(1) not in [x[0] for x in foot]:
                        foot.append((m.group(1), m.group(3).strip()[:200]))
    lines = [f"run {run}: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP"]
    lines += [f"  FAIL {k}   [{v}]" for k, v in sorted(fails.items())]
    lines += [f"  {k} {v}" for k, v in foot]
    return "\n".join(lines), counts, fails


def failed_jobs(run, out_dir):
    """Names of the jobs the run's INDEX.md lists as failed (summarise() has fetched it)."""
    names = set()
    for dp, _, fs in os.walk(os.path.join(out_dir, f"r{run}")):
        if "INDEX.md" in fs:
            with open(os.path.join(dp, "INDEX.md"), errors="replace") as fh:
                names |= set(INDEX_ROW.findall(fh.read()))
    return names


def run_step(step, out_dir):
    sid, workflow, suite, _, _, what = step
    say(f"step {sid}: {workflow} {suite!r} ({what})")
    run, jobs = dispatch(workflow, suite)
    say(f"step {sid}: run {run}, {jobs} jobs")
    rc = wait(run, jobs)
    text, counts, fails = summarise(run, out_dir)
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, f"{sid}.summary.txt"), "w") as fh:
        fh.write(f"step {sid} {workflow} {suite}\nexit {rc}\n{text}\n")
    ok = counts["FAIL"] == 0 and (rc == 0 or (rc == 1 and failed_jobs(run, out_dir) <= EXPECTED_FAILED_JOBS.get(sid, set())))
    say(f"step {sid}: {'PASS' if ok else 'FAILED'} (exit {rc})\n{text}")
    return ok


def lanes(steps):
    """Sequential lists run side by side for rig-1 and rig-sa steps; 'both' steps run alone, in order, after them."""
    rig = [s for s in steps if s[3] == "rig" and s[0] != "8"]
    sa = [s for s in steps if s[3] == "sa"]
    both = [s for s in steps if s[3] == "both"]
    soak = [s for s in steps if s[0] == "8"]
    return [(rig, sa), (both, []), (soak, [])]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "run", "summary"])
    ap.add_argument("run", nargs="?", help="summary: the run number")
    ap.add_argument("--from", dest="start", help="skip the steps before this id")
    ap.add_argument("--only", help="comma separated ids")
    ap.add_argument("--owner-notified", default="", help="comma separated ids of the stages the owner was told about in the conversation")
    ap.add_argument("--out", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "dmz-campaign"))
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        for sid, wf, suite, lane, notice, what in STEPS:
            print(f"{sid:4} {lane:5} {wf:24} {suite!r:62} {'OWNER NOTICE' if notice else ''}  {what}")
        return 0
    if a.cmd == "summary":
        if not a.run:
            ap.error("summary needs a run number")
        print(summarise(int(a.run), a.out)[0])
        return 0
    steps = STEPS
    if a.only:
        want = set(a.only.split(","))
        steps = [s for s in steps if s[0] in want]
    elif a.start:
        ids = [s[0] for s in STEPS]
        if a.start not in ids:
            ap.error("--from: no such step")
        steps = STEPS[ids.index(a.start):]
    told = set(filter(None, a.owner_notified.split(",")))
    for s in steps:
        if s[4] and s[0] not in told:
            print(f"step {s[0]} ({s[5]}) needs the owner told first (CLAUDE.md); tell them, then pass --owner-notified {s[0]}", file=sys.stderr)
            return 3
    failed = []
    for left, right in lanes(steps):
        results = {}

        def lane(name, seq):
            for st in seq:
                if not run_step(st, a.out):
                    results[name] = st[0]
                    return

        ts = [threading.Thread(target=lane, args=(n, seq)) for n, seq in (("a", left), ("b", right)) if seq]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        failed += list(results.values())
        if failed:
            say(f"stopping: step(s) {', '.join(failed)} failed; read OUT/<id>.summary.txt, fix, and re-run with --from")
            return 1
    say("every step passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
