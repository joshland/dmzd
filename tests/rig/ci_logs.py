#!/usr/bin/env python3
"""Download Forgejo Actions runs, job logs and artifacts into a folder Claude can read.

Stdlib only. Credentials: credentials/forgejo.ini (format: docs/admin/credentials-format.md).

    ci_logs.py whoami                       check the token and show the account
    ci_logs.py list  [--limit 15] [--workflow rig-inventory] [--status failure]
    ci_logs.py fetch [RUN ...] [--latest N] [--workflow NAME] [--sha SHA|HEAD] [--wait]
                     [--artifacts] [--no-logs]

--sha picks the runs for a commit (a prefix, or HEAD). --wait first polls until those runs have
finished (and, with --sha, until at least one exists), so after a push one command waits and reads:
    git push && ci_logs.py fetch --sha HEAD --wait --workflow rig-inventory

Output (default ci-logs/, git-ignored):
    ci-logs/INDEX.md                        what was fetched, one line per run
    ci-logs/run-<N>/INDEX.md                run summary, job table, failing lines, artifact list
    ci-logs/run-<N>/run.json                raw run record
    ci-logs/run-<N>/jobs/<job>.log          plain-text log (ANSI/CR removed, ::group:: kept)
    ci-logs/run-<N>/artifacts/<name>/...    unzipped artifacts

Sources, tried in order: the REST API (token), then the web routes with the token, then a web
session (needs `password` in the profile). INDEX.md says which was used. Tokens and passwords
are never printed or written.
"""
import argparse
import configparser
import datetime
import http.cookiejar
import io
import json
import os
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
FORMAT = 1
DONE = {"success", "failure", "cancelled", "skipped", "completed"}


class Error(Exception):
    pass


# ----------------------------------------------------------- credentials ---
def _perm_check(path):
    st = os.stat(path)
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise Error(f"{path} is accessible by group/other (mode {stat.S_IMODE(st.st_mode):04o}); chmod it to 0700/0600")


def load_profile(cred_dir, name, env=None, filename="forgejo.ini"):
    """-> dict(url, username, token, password, repo, expires, name). Env overrides the file (pass env={} to ignore it)."""
    env = os.environ if env is None else env
    p = {"name": name}
    path = os.path.join(cred_dir, filename)
    if os.path.exists(path):
        _perm_check(cred_dir)
        _perm_check(path)
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(path, encoding="utf-8")
        if name not in cp:
            raise Error(f"profile [{name}] not found in {path} (have: {', '.join(cp.sections()) or 'none'})")
        sec = cp[name]
        fmt = sec.get("format", "")
        if not fmt.isdigit() or int(fmt) > FORMAT:
            raise Error(f"[{name}] format = {fmt!r}: this tool reads format {FORMAT}")
        p.update({k: sec.get(k) for k in ("url", "username", "token", "password", "repo", "expires")})
        if not p.get("token") and sec.get("token_file"):
            tf = os.path.join(cred_dir, sec["token_file"])
            _perm_check(tf)
            p["token"] = open(tf).read().strip()
    if os.environ.get("DMZ_CI_REPO"):               # the repository whose runs and dispatches this tool reads (owner/name)
        p["repo"] = os.environ["DMZ_CI_REPO"]
    for key, var in (("url", "FORGEJO_URL"), ("token", "FORGEJO_TOKEN"), ("username", "FORGEJO_USER"),
                     ("password", "FORGEJO_PASSWORD")):
        if env.get(var):
            p[key] = env[var]
    if not p.get("url") or not (p.get("token") or p.get("password")):
        raise Error(f"no credentials: create {path} (see docs/admin/credentials-format.md) or set FORGEJO_URL/FORGEJO_TOKEN")
    p["url"] = p["url"].rstrip("/")
    if p.get("expires"):
        try:
            left = (datetime.date.fromisoformat(p["expires"]) - datetime.date.today()).days
        except ValueError:
            raise Error(f"[{name}] expires = {p['expires']!r}: expected YYYY-MM-DD")
        if left < 0:
            raise Error(f"token expired on {p['expires']}")
        if left <= 14:
            print(f"warning: token expires in {left} days ({p['expires']})", file=sys.stderr)
    return p


# ---------------------------------------------------------------- client ---
class Client:
    def __init__(self, prof, repo, debug=False):
        self.p, self.repo, self.debug = prof, repo, debug
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.session = False
        self.used = set()

    def _get(self, path, token=True, accept=None):
        req = urllib.request.Request(self.p["url"] + path)
        if token and self.p.get("token"):
            req.add_header("Authorization", "token " + self.p["token"])
        if accept:
            req.add_header("Accept", accept)
        try:
            with self.opener.open(req, timeout=60) as r:
                body, ctype, code = r.read(), r.headers.get("Content-Type", ""), r.status
                final = r.geturl()
        except urllib.error.HTTPError as ex:
            if self.debug:
                print(f"  GET {path} -> {ex.code}", file=sys.stderr)
            raise Error(f"HTTP {ex.code} for {path}")
        except urllib.error.URLError as ex:
            raise Error(f"cannot reach {self.p['url']}: {ex.reason}")
        if self.debug:
            print(f"  GET {path} -> {code} {ctype.split(';')[0]}", file=sys.stderr)
        if "/user/login" in final and "/user/login" not in path:
            raise Error(f"login required for {path}")
        return body, ctype

    def api(self, path):
        body, ctype = self._get("/api/v1" + path, accept="application/json")
        if "json" not in ctype:
            raise Error(f"API {path}: not JSON")
        return json.loads(body)

    def login(self):
        """Web session from username+password (fallback for web routes that refuse tokens)."""
        if self.session:
            return
        if not (self.p.get("username") and self.p.get("password")):
            raise Error("web session needs username and password in the profile")
        page, _ = self._get("/user/login", token=False)
        m = re.search(r'name="_csrf"\s+value="([^"]+)"', page.decode("utf-8", "replace")) or \
            re.search(r'value="([^"]+)"\s+name="_csrf"', page.decode("utf-8", "replace"))
        if not m:
            raise Error("login form: no _csrf field found")
        data = urllib.parse.urlencode({"_csrf": m.group(1), "user_name": self.p["username"],
                                       "password": self.p["password"]}).encode()
        try:
            self.opener.open(urllib.request.Request(self.p["url"] + "/user/login", data=data), timeout=60).read()
        except urllib.error.HTTPError as ex:
            raise Error(f"login failed: HTTP {ex.code}")
        self._get("/user/settings", token=False)           # raises if we were bounced to /user/login
        self.session = True
        self.used.add("web-session")

    def web(self, path):
        """Web route: token first, then (if possible) a password session."""
        try:
            body, _ = self._get(path)
            self.used.add("web-token")
            return body
        except Error as first:
            if not (self.p.get("password") and self.p.get("username")):
                raise Error(f"{first}; add `password` to the profile to use a web session")
        self.login()
        body, _ = self._get(path, token=False)
        return body


# ------------------------------------------------------------ operations ---
def clean_log(raw):
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    return ANSI.sub("", text)


def run_number(r):
    return r.get("index_in_repo") or r.get("run_number") or r.get("id")


def list_runs(c, limit, workflow=None, status=None, sha=None):
    runs = []
    try:
        d = c.api(f"/repos/{c.repo}/actions/runs?limit={limit * 3 if workflow or status or sha else limit}")
        runs = d.get("workflow_runs", d if isinstance(d, list) else [])
        c.used.add("api")
    except Error as ex:
        if "HTTP 401" in str(ex) or "HTTP 403" in str(ex):
            raise Error(f"{ex}: the token is refused (scope read:repository? read access to the repo?)")
        # fall through to the HTML listing
        body = c.web(f"/{c.repo}/actions").decode("utf-8", "replace")
        nums = sorted({int(n) for n in re.findall(rf"/{re.escape(c.repo)}/actions/runs/(\d+)", body)}, reverse=True)
        runs = [{"run_number": n, "status": "?", "path": ""} for n in nums]
    if workflow:
        runs = [r for r in runs if workflow in (r.get("path") or "") or workflow in (r.get("name") or "")
                or workflow in (r.get("workflow_id") or "") or workflow in (title(r) or "")]
    if status:
        runs = [r for r in runs if status in (r.get("conclusion") or r.get("status") or "")]
    if sha:
        runs = [r for r in runs if (r.get("head_sha") or r.get("commit_sha") or "").startswith(sha)]
    return runs[:limit]


def title(r):
    return r.get("display_title") or r.get("title") or r.get("name") or ""


def finished(r):
    return (r.get("conclusion") or r.get("status") or "") in DONE


def resolve_sha(sha):
    if sha.upper() == "HEAD":
        try:
            return subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
        except (OSError, subprocess.CalledProcessError) as ex:
            raise Error(f"cannot resolve HEAD: {ex}")
    return sha


def wait_runs(c, want, workflow, status, sha, timeout, interval, sleep=time.sleep, now=time.monotonic):
    """Poll until the selected runs exist (when a sha is given) and have all finished."""
    end = now() + timeout
    shown = None
    while True:
        runs = list_runs(c, want, workflow, status, sha)
        pending = [r for r in runs if not finished(r)]
        state = (len(runs), len(pending))
        if state != shown:
            print(f"waiting: {len(runs)} run(s), {len(pending)} not finished", file=sys.stderr)
            shown = state
        if (runs or not sha) and not pending:
            return runs
        if now() >= end:
            raise Error(f"timed out after {timeout}s: " + (f"{len(pending)} run(s) still running" if runs else "no run for that commit yet (did the push match the workflow's paths?)"))
        sleep(interval)


def list_jobs(c, run):
    rid = run.get("id")
    if rid is None:
        return None
    try:
        d = c.api(f"/repos/{c.repo}/actions/runs/{rid}/jobs")
        return d if isinstance(d, list) else d.get("jobs", [])
    except Error:
        return None


def safe(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name)).strip("_") or "job"


def job_log(c, run, job, idx):
    """Raw log text for a job, API first then web routes."""
    if job and job.get("id") is not None:
        try:
            body, _ = c._get(f"/api/v1/repos/{c.repo}/actions/jobs/{job['id']}/logs")
            c.used.add("api")
            return clean_log(body)
        except Error:
            pass
    return clean_log(c.web(f"/{c.repo}/actions/runs/{run_number(run)}/jobs/{idx}/logs"))


def fetch_run(c, run, out, want_logs=True, want_artifacts=False):
    n = run_number(run)
    rdir = os.path.join(out, f"run-{n}")
    os.makedirs(os.path.join(rdir, "jobs"), exist_ok=True)
    json.dump(run, open(os.path.join(rdir, "run.json"), "w"), indent=2, sort_keys=True)
    rows, notes = [], []
    if want_logs:
        jobs = list_jobs(c, run)
        if jobs is not None:
            items = list(enumerate(jobs))
        else:                                   # no job list: walk indexes until the web route 404s
            items = [(i, None) for i in range(64)]
        for idx, job in items:
            try:
                text = job_log(c, run, job, idx)
            except Error as ex:
                if job is None and idx > 0:
                    break
                notes.append(f"job {idx}: {ex}")
                if job is None:
                    break
                continue
            name = (job or {}).get("name")
            if not name:
                m = re.search(r"node=(\w+)", text)
                name = m.group(1) if m else f"job-{idx}"
            fn = f"{idx:02d}-{safe(name)}.log"
            hdr = f"# run {n} job {idx} {name}  status={(job or {}).get('conclusion') or (job or {}).get('status') or '?'}\n"
            open(os.path.join(rdir, "jobs", fn), "w").write(hdr + text)
            bad = [ln.strip() for ln in text.splitlines()
                   if re.search(r"\b(ERROR|FAIL|FINDING (fail|warn)|Traceback|panic)\b", ln)][:25]
            rows.append({"idx": idx, "name": name, "file": f"jobs/{fn}", "bad": bad,
                         "status": (job or {}).get("conclusion") or (job or {}).get("status") or "?",
                         "runner": (job or {}).get("runner_name") or ((job or {}).get("runs_on") or [""])[0], "lines": text.count("\n")})
    arts = []
    if want_artifacts:
        arts = fetch_artifacts(c, run, rdir, notes)
    write_run_index(rdir, run, rows, arts, notes, c)
    return {"run": n, "dir": rdir, "jobs": rows, "artifacts": arts, "notes": notes}


def fetch_artifacts(c, run, rdir, notes):
    got = []
    listing = []
    try:
        d = c.api(f"/repos/{c.repo}/actions/runs/{run['id']}/artifacts")
        listing = d if isinstance(d, list) else d.get("artifacts", [])  # some Forgejo versions answer a bare list
    except (Error, KeyError):
        notes.append("artifact list not available from the API; trying known names")
        listing = [{"name": f"inventory-{n}"} for n in ("hosta", "hostb", "hostc", "cli1", "cli2", "cliw")] + \
                  [{"name": "rig-inventory-report"}]
    for a in listing:
        name = a["name"]
        try:
            if a.get("id") is not None:
                body, _ = c._get(f"/api/v1/repos/{c.repo}/actions/artifacts/{a['id']}/zip")
            else:
                body = c.web(f"/{c.repo}/actions/runs/{run_number(run)}/artifacts/{name}")
            dest = os.path.join(rdir, "artifacts", safe(name))
            os.makedirs(dest, exist_ok=True)
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                for m in z.namelist():                      # no path traversal
                    if m.startswith("/") or ".." in m.split("/"):
                        continue
                    z.extract(m, dest)
            got.append(name)
        except (Error, zipfile.BadZipFile) as ex:
            if a.get("id") is not None:
                notes.append(f"artifact {name}: {ex}")
    return got


def write_run_index(rdir, run, rows, arts, notes, c):
    n = run_number(run)
    L = [f"# Run {n}: {title(run)}", "",
         f"- workflow: `{run.get('path') or run.get('workflow_id') or '?'}`  event: {run.get('event') or '?'}",
         f"- status: **{run.get('conclusion') or run.get('status') or '?'}**  "
         f"commit: `{(run.get('head_sha') or run.get('commit_sha') or '?')[:10]}`  branch: {run.get('head_branch') or run.get('prettyref') or '?'}",
         f"- started: {run.get('started_at') or run.get('started') or '?'}  finished: {run.get('completed_at') or run.get('stopped') or '?'}",
         f"- fetched via: {', '.join(sorted(c.used)) or '?'}", ""]
    if rows:
        L += ["## Jobs", "", "| # | job | status | runner | lines | log |", "|---|---|---|---|---|---|"]
        for r in rows:
            L.append(f"| {r['idx']} | {r['name']} | {r['status']} | {r['runner']} | {r['lines']} | `{r['file']}` |")
        for r in rows:
            if r["bad"]:
                L += ["", f"### {r['name']}: lines worth reading", "", "```"] + r["bad"] + ["```"]
    if arts:
        L += ["", "## Artifacts", ""] + [f"- `artifacts/{safe(a)}/`" for a in arts]
    if notes:
        L += ["", "## Notes", ""] + [f"- {x}" for x in notes]
    open(os.path.join(rdir, "INDEX.md"), "w").write("\n".join(L) + "\n")


def whoami(c, prof, repo):
    """Show the account and what it may do. /user needs the read:user scope; without it fall back
    to the repo's `permissions`, which is what matters for an audit account anyway."""
    try:
        u = c.api("/user")
        print(f"{u.get('login')} (admin={u.get('is_admin')}) on {prof['url']}")
        if u.get("is_admin"):
            print("warning: this account is an administrator; the audit account should not be", file=sys.stderr)
    except Error as ex:
        print(f"note: /user refused ({ex}); the token lacks the read:user scope. Checking repo access instead.",
              file=sys.stderr)
        print(f"profile user {prof.get('username')} on {prof['url']}")
    if repo:
        r = c.api(f"/repos/{repo}")
        perm = r.get("permissions") or {}
        print(f"repo {repo}: pull={perm.get('pull')} push={perm.get('push')} admin={perm.get('admin')}")
        if perm.get("push") or perm.get("admin"):
            print("warning: the audit account can write to this repo; it should be read-only", file=sys.stderr)
            return 2
        if not perm.get("pull"):
            print("warning: no read access to the repo", file=sys.stderr)
            return 2
    return 0


# ------------------------------------------------------------------ main ---
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["whoami", "list", "fetch"])
    ap.add_argument("runs", nargs="*", type=int, help="run numbers (fetch)")
    ap.add_argument("--profile", default=os.environ.get("FORGEJO_PROFILE", "ci-auditor"))
    ap.add_argument("--credentials", default=os.environ.get("DMZ_CREDENTIALS_DIR", os.path.join(ROOT, "credentials")))
    ap.add_argument("--repo")
    ap.add_argument("--out", default=os.path.join(ROOT, "ci-logs"))
    ap.add_argument("--limit", type=int, default=15)
    ap.add_argument("--latest", type=int, metavar="N", help="fetch the N most recent runs")
    ap.add_argument("--workflow", help="only runs whose workflow path/name contains this")
    ap.add_argument("--sha", help="only runs for this commit (prefix, or HEAD)")
    ap.add_argument("--wait", action="store_true", help="wait for the selected runs to finish before fetching")
    ap.add_argument("--timeout", type=int, default=1800, help="--wait limit in seconds")
    ap.add_argument("--interval", type=int, default=10, help="--wait poll period in seconds")
    ap.add_argument("--status", help="only runs with this status/conclusion (e.g. failure)")
    ap.add_argument("--artifacts", action="store_true", help="also download and unzip artifacts")
    ap.add_argument("--no-logs", action="store_true")
    ap.add_argument("--debug", action="store_true", help="show HTTP status lines (never secrets)")
    a = ap.parse_args(argv)
    try:
        prof = load_profile(a.credentials, a.profile)
        repo = a.repo or prof.get("repo")
        if not repo and a.cmd != "whoami":
            raise Error("no repo: pass --repo owner/name or set repo in the profile")
        c = Client(prof, repo, a.debug)
        if a.cmd == "whoami":
            return whoami(c, prof, repo)
        if a.cmd == "list":
            for r in list_runs(c, a.limit, a.workflow, a.status):
                print(f"{run_number(r):>5}  {(r.get('conclusion') or r.get('status') or '?'):<10} "
                      f"{(r.get('event') or ''):<18} {(r.get('path') or r.get('workflow_id') or '').split('@')[0]:<40} "
                      f"{title(r)[:50]}")
            return 0
        runs = []
        if a.runs:
            allruns = {run_number(r): r for r in list_runs(c, 200)}
            runs = [allruns.get(n) or {"run_number": n, "index_in_repo": n} for n in a.runs]
        else:
            sha = resolve_sha(a.sha) if a.sha else None
            if a.wait:
                runs = wait_runs(c, a.latest or 1, a.workflow, a.status, sha, a.timeout, a.interval)
            else:
                runs = list_runs(c, a.latest or 1, a.workflow, a.status, sha)
        if not runs:
            raise Error("no matching runs")
        for r in runs:
            if (r.get("status") or r.get("conclusion")) and not finished(r):
                print(f"note: run {run_number(r)} is still {r.get('status') or '?'}; its logs are partial", file=sys.stderr)
        os.makedirs(a.out, exist_ok=True)
        done = [fetch_run(c, r, a.out, not a.no_logs, a.artifacts) for r in runs]
        idx = ["# CI logs fetched", "", f"- {datetime.datetime.now().isoformat(timespec='seconds')} from {prof['url']}/{repo}", ""]
        for d in done:
            idx.append(f"- run {d['run']}: {len(d['jobs'])} job logs, {len(d['artifacts'])} artifacts -> `run-{d['run']}/INDEX.md`")
        open(os.path.join(a.out, "INDEX.md"), "w").write("\n".join(idx) + "\n")
        print("\n".join(idx))
        return 0
    except Error as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
