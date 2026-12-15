#!/usr/bin/env python3
"""Start and follow rig runs without a push: dispatch a workflow, show a run's job states, wait for it to finish. Stdlib only.

    ci_run.py dispatch rig-suite.yml --suite "phases: V; he: off"     start a run (prints the run number)
    ci_run.py dispatch rig-inventory.yml                              the read-only collection
    ci_run.py state 79                                                job states of a run
    ci_run.py wait 79 [--timeout 3600]                                until every job is terminal; exit 0 only if all succeeded

Two accounts, two files (docs/ci/RIG-ACCESS.md): dispatching uses `credentials/dispatcher.ini` profile [ci-dispatch] (a token that
can write Actions); reading uses `credentials/forgejo.ini` profile [ci-auditor] (read only). A token is never printed.

Safety: a dispatch is refused while any job of a run on the same rig (rig-1/2 and cliw, rig-sa, or rig 1b; ci.yml never counts) is still queued or running (a second run queues behind the first on the rig
and, when it starts, can kill the first one's coordinator); `rig-stage1`, `rig-reboot`, `rig-provision` and `rig-network` change or
reboot nodes and need --confirmed; --dry-run prints the request and sends nothing. Exit codes: 0 done, 1 a job failed, 2 timeout or
unknown run, 3 refused (rig busy or confirmation missing), 4 usage or credentials error.
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ci_logs  # noqa: E402
import phasenames  # noqa: E402

DONE = {"success", "failure", "cancelled", "skipped", "completed"}
GATED = {"rig-stage1.yml", "rig-reboot.yml", "rig-provision.yml", "rig-network.yml"}
WORKFLOW_RE = re.compile(r"^[A-Za-z0-9._-]+\.ya?ml$")
REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
SUITE_RE = re.compile(r"^[A-Za-z0-9 :;,._=-]*$")
INPUT_RE = re.compile(r"^[A-Za-z0-9._/,-]*$")         # other dispatch inputs (impl, dmzd_ref, features: a comma list): no space, no ; : =


class Refused(Exception):
    pass


def default_cred_dir():
    return os.environ.get("DMZ_CREDENTIALS_DIR") or os.path.join(HERE, "..", "..", "credentials")


def reader(cred_dir, profile="ci-auditor"):
    prof = ci_logs.load_profile(cred_dir, profile)
    return prof, ci_logs.Client(prof, prof.get("repo") or "")


def job_states(client, repo, run):
    """[(name, status)] of one run, from the tasks list (the runs list is empty for runs started before the repo moved)."""
    d = client.api(f"/repos/{repo}/actions/tasks?limit=100")
    return [(t["name"], t["status"]) for t in d.get("workflow_runs", []) if t.get("run_number") == run]


def rig_groups(workflow):
    """Which rigs a workflow uses: {"rig"} (rig-1, rig-2, cliw), {"sa"} (rig-sa), both, or none (ci.yml, packages, release: the docker runners,
    not a rig; they never block a dispatch: docs/ci/TEST-STREAMLINING-NOTES.md item 3)."""
    w = workflow or ""
    if w.startswith("rig-fed-"):
        return {"fed"}  # rig-fedora (dmzd on Fedora): its own nodes and group
    if w.startswith("rig-deb-"):
        return {"deb"}  # rig-deb (dmzd on Debian, Q-PKG-9): its own nodes and group
    if w.startswith("rig-sa-"):
        return {"sa"}
    if w == "rig-single-suite.yml":
        return {"single", "rig"}  # the lane's DUT (hostc) and client (cli2's network) are rig-2's: never beside a run that uses them
    if w.startswith("rig-single-"):
        return {"single"}
    if w.startswith("rig-1b-"):
        # rig 1b has its own nodes and group, but its isonet1 reaches rig 1's LAN (2026-11-27, runs 889/890 beside perf run 884: rig 1b's ens19
        # took DHCP leases with router 10.50.17.1, hosta's LAN, and its test dnsmasq served DHCP there): never beside a rig 1 run, nor beside another 1b run
        return {"1b", "rig"}
    if w in ("rig-failover-suite.yml", "rig-perf-suite.yml", "rig-xrig-suite.yml", "rig-mesh-suite.yml"):
        return {"rig", "sa"}
    if w.startswith("rig-") or w == "runner-probe.yml":
        return {"rig"}
    return set()


def busy(client, repo, workflow=None):
    """Names of jobs that are not terminal on a rig that `workflow` would use (every rig when None): that rig is in use."""
    want = rig_groups(workflow) if workflow else {"rig", "sa", "single", "1b", "fed"}
    # The runs list answers in seconds; the tasks list takes minutes while the server is loaded (it timed out every dispatch after a push). A run that is not
    # terminal is among the newest 50, so the runs list is enough; the tasks list is the fallback when the runs list fails.
    try:
        d = client.api(f"/repos/{repo}/actions/runs?limit=50")
    except Exception:
        d = client.api(f"/repos/{repo}/actions/tasks?limit=100")
    return sorted(f"run {t.get('run_number') or t.get('index_in_repo')} {t.get('name') or t.get('title')} ({t['status']})" for t in d.get("workflow_runs", [])
                  if t.get("status") not in DONE and rig_groups(t.get("workflow_id")) & want)


def check_dispatch_args(workflow, suite, inputs, ref):
    if not WORKFLOW_RE.match(workflow):
        raise ValueError("the workflow is a file name such as rig-suite.yml")
    if not REF_RE.match(ref):
        raise ValueError("--ref: letters, digits and . _ / - only")
    if suite is not None and not SUITE_RE.match(suite):
        raise ValueError("--suite: letters, digits, space and : ; , . _ = - only")
    for k, v in inputs.items():
        if not re.match(r"^[A-Za-z0-9_]+$", k) or not (INPUT_RE.match(v) if k != "suite" else SUITE_RE.match(v)):
            raise ValueError(f"--input {k}: odd characters")


def dispatch(cred_dir, workflow, suite=None, inputs=None, ref="master", confirmed=False, dry_run=False, force=False, out=print):
    """-> run number (or None for a dry run). Raises Refused when the rig is busy or a gated workflow lacks --confirmed."""
    inputs = dict(inputs or {})
    if suite is not None:
        inputs["suite"] = suite
    check_dispatch_args(workflow, suite, inputs, ref)
    if workflow in GATED and not confirmed:
        raise Refused(f"{workflow} changes or reboots nodes: add --confirmed once the owner has said go for this run")
    rprof, rcl = reader(cred_dir)
    repo = rprof.get("repo")
    if not repo:
        raise ValueError("the [ci-auditor] profile has no repo = owner/name")
    wait_for = [] if force else busy(rcl, repo, workflow)       # --force does not ask: the tasks list takes minutes while the server is loaded, and the caller has looked
    if wait_for and not force:
        raise Refused("the rig is busy, not dispatching: " + "; ".join(wait_for[:4]))
    body = {"ref": ref, "return_run_info": True}
    if inputs:
        body["inputs"] = inputs
    url = f"/api/v1/repos/{repo}/actions/workflows/{workflow}/dispatches"
    out(f"dispatch {workflow} on {ref} in {repo}" + (f" with {inputs}" if inputs else ""))
    if dry_run:
        out(f"dry run: POST {url} {json.dumps(body)}")
        return None
    dprof = ci_logs.load_profile(cred_dir, "ci-dispatch", env={}, filename="dispatcher.ini")
    if dprof.get("repo") and dprof["repo"] != repo:
        raise ValueError(f"dispatcher.ini names {dprof['repo']} but forgejo.ini names {repo}")
    req = urllib.request.Request(dprof["url"] + url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "token " + dprof["token"], "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode()
            code = r.status
    except urllib.error.HTTPError as ex:
        msg = ex.read().decode("utf-8", "replace")[:200]
        ex.close()
        raise Refused(f"the server refused the dispatch: HTTP {ex.code} {msg}")
    info = json.loads(raw) if raw.strip().startswith("{") else {}
    out(f"started: HTTP {code}, run {info.get('run_number', '?')} (id {info.get('id', '?')}), {len(info.get('jobs') or [])} jobs"
        f" (pass --jobs {len(info.get('jobs') or [])} to `wait`: later jobs of the chain only appear when they start)")
    return info.get("run_number")


def summarize(states):
    from collections import Counter
    c = Counter(s for _, s in states)
    live = sorted(n for n, s in states if s not in DONE)
    return dict(c), live


def state(cred_dir, run, out=print):
    prof, cl = reader(cred_dir)
    states = job_states(cl, prof["repo"], run)
    if not states:
        out(f"run {run}: no jobs found")
        return 2
    counts, live = summarize(states)
    out(f"run {run}: {counts}" + (f"  still going: {', '.join(live[:6])}" + (" ..." if len(live) > 6 else "") if live else ""))
    if live:
        return 2
    return 0 if set(counts) <= {"success", "skipped"} else 1


def wait(cred_dir, run, timeout=3600, interval=30, out=print, sleep=time.sleep, now=time.monotonic, jobs=None):
    """jobs: how many jobs the run has (the dispatch prints it). Without it, 'every job I can see is terminal' is all that is known, and
    a chain whose later jobs have not started yet looks finished."""
    prof, cl = reader(cred_dir)
    end, steady = now() + timeout, 0
    while now() < end:
        states = job_states(cl, prof["repo"], run)
        counts, live = summarize(states) if states else ({}, ["(not started)"])
        if states and jobs and len(states) < jobs:
            live = live + [f"({jobs - len(states)} jobs have not started)"]
        out(f"{time.strftime('%H:%M:%S')} run {run}: {counts}" + (f"  still going: {', '.join(live[:4])}" if live else ""))
        steady = steady + 1 if states and not live else 0
        if steady >= 2:               # twice in a row: a queued job that has not started yet would show up as live
            return 0 if set(counts) <= {"success", "skipped"} else 1
        sleep(interval)
    out(f"timeout after {timeout}s")
    return 2


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--credentials", default=default_cred_dir())
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dispatch")
    d.add_argument("workflow")
    d.add_argument("--suite", help="replaces tests/rig/SUITE for this run (rig-suite only), e.g. 'phases: V; he: off'")
    d.add_argument("--input", action="append", default=[], metavar="K=V")
    d.add_argument("--ref", default="master")
    d.add_argument("--confirmed", action="store_true")
    d.add_argument("--dry-run", action="store_true")
    d.add_argument("--force", action="store_true", help="dispatch although jobs are running (the run queues behind them)")
    sub.add_parser("phases", help="the short names of the phases and their letters")
    s = sub.add_parser("state")
    s.add_argument("run", type=int)
    w = sub.add_parser("wait")
    w.add_argument("run", type=int)
    w.add_argument("--timeout", type=int, default=3600)
    w.add_argument("--interval", type=int, default=30)
    w.add_argument("--jobs", type=int, help="the run's job count (printed by dispatch): do not finish before that many have appeared")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "phases":
            print(phasenames.table())
            return 0
        if a.cmd == "dispatch":
            a.suite = phasenames.resolve_suite(a.suite)  # `phases: ha vpn` is `phases: B C`
            inputs = dict(x.split("=", 1) for x in a.input if "=" in x)
            dispatch(a.credentials, a.workflow, a.suite, inputs, a.ref, a.confirmed, a.dry_run, a.force)
            return 0
        if a.cmd == "state":
            return state(a.credentials, a.run)
        return wait(a.credentials, a.run, a.timeout, a.interval, jobs=a.jobs)
    except Refused as ex:
        print(f"ci_run: {ex}", file=sys.stderr)
        return 3
    except (ValueError, ci_logs.Error) as ex:
        print(f"ci_run: {ex}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
