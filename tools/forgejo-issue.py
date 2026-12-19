#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Forgejo issues as messages between agent sessions, on any repository of one organization.

The account and token are in an INI file (default `credentials/cliffbot.ini`, or $DMZ_AGENT_CREDS; profile [agent], or
$DMZ_AGENT_PROFILE) with keys url, org, user, token. The file must be mode 0600 or stricter. The token is sent only in the
Authorization header and is never printed: every line this tool writes, a server's error text included, has it removed.
Do not read the file any other way.

    forgejo-issue.py whoami                               the account, and whether it is in the organization
    forgejo-issue.py repos                                the organization's repositories with issues on
    forgejo-issue.py list [--repo R] [--state S] [--label L]...
    forgejo-issue.py show N [--repo R]                    an issue and its comments
    forgejo-issue.py new --title T (--body B | --body-file F) [--label L]... [--repo R]
    forgejo-issue.py comment N (--body B | --body-file F) [--repo R]
    forgejo-issue.py close N [--body B | --body-file F] [--repo R]
    forgejo-issue.py labels-init [--repo R]               create the agent labels that are missing
    forgejo-issue.py check [REPO]...                      what the token can do on each repository (default dmzd, dmzd-security)

R is a repository of the organization, `dmzd` or `Firewallers/dmzd` (default dmzd); one outside it is refused.
Exit codes: 0 done, 1 the server refused, 2 usage, 4 credentials.
"""
import argparse
import configparser
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CREDS = os.path.join(HERE, "..", "credentials", "cliffbot.ini")
DEFAULT_REPO = "dmzd"
CHECK_REPOS = ["dmzd", "dmzd-security"]

# The agent labels (agent-msg, the sender, blocking): name, colour, description.
AGENT_LABELS = [
    ("agent-msg", "#5319e7", "A message between agent sessions"),
    ("blocking", "#b60205", "The sender waits on the answer"),
    ("from:ui-next", "#1d76db", "Sent by the ui-next session"),
    ("from:sense-parity", "#0e8a16", "Sent by the sense-parity session"),
]


class CredError(Exception):
    pass


class APIError(Exception):
    pass


def load_creds(path, profile):
    """The profile's url, org, user and token. Refuses a missing, empty or group/world-readable file; names no value."""
    try:
        st = os.stat(path)
    except OSError:
        raise CredError(f"{path}: not found")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CredError(f"{path}: mode {stat.S_IMODE(st.st_mode):04o}; make it 0600")
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read(path)
    except configparser.Error:
        raise CredError(f"{path}: not a valid INI file")
    if not cp.has_section(profile):
        raise CredError(f"{path}: no profile [{profile}]")
    c = {k: cp.get(profile, k, fallback="").strip() for k in ("url", "org", "user", "token")}
    missing = [k for k, v in c.items() if not v]
    if missing:
        raise CredError(f"{path} [{profile}]: empty {', '.join(missing)}")
    if not c["url"].startswith("https://"):
        raise CredError(f"{path} [{profile}]: url must be https")
    c["url"] = c["url"].rstrip("/")
    return c


class Client:
    """The Forgejo API with one token. opener is urllib.request.urlopen, or a fake in the tests."""

    def __init__(self, creds, opener=None):
        self.c = creds
        self.open = opener or urllib.request.urlopen

    def redact(self, s):
        t = self.c["token"]
        return s.replace(t, "<token>") if t else s

    def call(self, method, path, body=None, query=None):
        url = self.c["url"] + "/api/v1" + path
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Authorization": "token " + self.c["token"], "Accept": "application/json",
                                              "Content-Type": "application/json"})
        try:
            with self.open(req, timeout=30) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")[:500]
            raise APIError(self.redact(f"{method} {path}: HTTP {e.code}: {text}"))
        except urllib.error.URLError as e:
            raise APIError(self.redact(f"{method} {path}: {e.reason}"))
        return json.loads(raw) if raw else None

    def pages(self, path, query=None):
        out, page = [], 1
        while True:
            q = dict(query or {}, page=page, limit=50)
            got = self.call("GET", path, query=q) or []
            out.extend(got)
            if len(got) < 50:
                return out
            page += 1

    def repo(self, name):
        """`org/name` for a repository of the organization; another organization is refused."""
        org = self.c["org"]
        if "/" in name:
            o, n = name.split("/", 1)
            if o.lower() != org.lower():
                raise APIError(f"{name}: not a repository of {org}")
            name = n
        if not name or "/" in name:
            raise APIError(f"{name!r}: not a repository name")
        return f"{org}/{name}"

    def label_ids(self, repo, names):
        """Label ids by name: the repository's labels, then the organization's. A missing one is refused."""
        known = {l["name"]: l["id"] for l in self.pages(f"/repos/{repo}/labels")}
        if any(n not in known for n in names):
            known.update({l["name"]: l["id"] for l in self.pages(f"/orgs/{self.c['org']}/labels")})
        missing = [n for n in names if n not in known]
        if missing:
            raise APIError(f"{repo}: no label {', '.join(missing)} (run labels-init)")
        return [known[n] for n in names]


def check(cl, repos, say):
    """Per repository: visible, issues on, issues readable, the account's permission, the agent labels found. Writes nothing."""
    bad = 0
    org_labels = None
    for name in repos:
        repo = cl.repo(name)
        try:
            r = cl.call("GET", f"/repos/{repo}")
        except APIError as e:
            say(f"{repo}: NOT VISIBLE to this token ({'404: a private repository the token or its team does not reach' if 'HTTP 404' in str(e) else e})")
            bad += 1
            continue
        p = r.get("permissions") or {}
        perm = "admin" if p.get("admin") else "write" if p.get("push") else "read" if p.get("pull") else "none"
        line = f"{repo}: {'private' if r.get('private') else 'public'}, issues {'on' if r.get('has_issues') else 'OFF'}, repository permission {perm}"
        try:
            cl.call("GET", f"/repos/{repo}/issues", query={"state": "all", "type": "issues", "limit": 1})
            line += ", issues readable"
        except APIError as e:
            line += f", issues NOT readable ({e})"
            bad += 1
        if org_labels is None:
            try:
                org_labels = {l["name"] for l in cl.pages(f"/orgs/{cl.c['org']}/labels")}
            except APIError:
                org_labels = set()
        try:
            have = {l["name"] for l in cl.pages(f"/repos/{repo}/labels")} | org_labels
        except APIError:
            have = org_labels
        missing = [l[0] for l in AGENT_LABELS if l[0] not in have]
        line += "; labels: " + ("all there" if not missing else "missing " + ", ".join(missing))
        if not r.get("has_issues"):
            bad += 1
        say(line)
    say("Writing is not tested here: the first real issue is the test (the team's Issues: Write, the token's issue scope).")
    return 1 if bad else 0


def body_of(a):
    if getattr(a, "body_file", None):
        with open(a.body_file, encoding="utf-8") as f:
            return f.read()
    return getattr(a, "body", None)


def run(a, cl, out):
    say = lambda s="": out.write(cl.redact(s) + "\n")
    if a.cmd == "whoami":
        u = cl.call("GET", "/user")
        orgs = [o.get("username") or o.get("name") for o in cl.pages("/user/orgs")]
        inorg = cl.c["org"].lower() in [str(o).lower() for o in orgs]
        say(f"{u['login']} on {cl.c['url']}; {'a member of' if inorg else 'NOT a member of'} {cl.c['org']}")
        if u["login"] != cl.c["user"]:
            say(f"note: the token is {u['login']}'s, the file says user {cl.c['user']}")
        return 0
    if a.cmd == "repos":
        for r in cl.pages(f"/orgs/{cl.c['org']}/repos"):
            say(f"{r['name']:<32} {'private' if r.get('private') else 'public ':<8} issues {'on' if r.get('has_issues') else 'off'}")
        return 0
    if a.cmd == "check":
        return check(cl, a.repos or CHECK_REPOS, say)
    repo = cl.repo(a.repo)
    if a.cmd == "list":
        q = {"state": a.state, "type": "issues"}
        if a.label:
            q["labels"] = ",".join(a.label)
        for i in cl.pages(f"/repos/{repo}/issues", q):
            labels = ",".join(l["name"] for l in i.get("labels") or [])
            say(f"#{i['number']:<5} {i['state']:<6} {i['user']['login']:<20} {i['title']}" + (f"  [{labels}]" if labels else ""))
        return 0
    if a.cmd == "show":
        i = cl.call("GET", f"/repos/{repo}/issues/{a.number}")
        say(f"#{i['number']} {i['title']} ({i['state']}, {i['user']['login']}, {i['created_at']})")
        say("labels: " + (", ".join(l["name"] for l in i.get("labels") or []) or "none"))
        say(i.get("html_url", ""))
        say()
        say(i.get("body") or "")
        for c in cl.pages(f"/repos/{repo}/issues/{a.number}/comments"):
            say()
            say(f"--- {c['user']['login']}, {c['created_at']}")
            say(c.get("body") or "")
        return 0
    if a.cmd == "new":
        body = body_of(a)
        if not body:
            raise APIError("new: give --body or --body-file")
        req = {"title": a.title, "body": body}
        if a.label:
            req["labels"] = cl.label_ids(repo, a.label)
        i = cl.call("POST", f"/repos/{repo}/issues", req)
        say(f"#{i['number']} {i.get('html_url', '')}")
        return 0
    if a.cmd == "comment":
        body = body_of(a)
        if not body:
            raise APIError("comment: give --body or --body-file")
        c = cl.call("POST", f"/repos/{repo}/issues/{a.number}/comments", {"body": body})
        say(c.get("html_url", "commented"))
        return 0
    if a.cmd == "close":
        body = body_of(a)
        if body:
            cl.call("POST", f"/repos/{repo}/issues/{a.number}/comments", {"body": body})
        i = cl.call("PATCH", f"/repos/{repo}/issues/{a.number}", {"state": "closed"})
        say(f"#{i['number']} closed")
        return 0
    if a.cmd == "labels-init":
        have = {l["name"] for l in cl.pages(f"/repos/{repo}/labels")}
        for name, color, desc in AGENT_LABELS:
            if name in have:
                say(f"{name}: there")
                continue
            cl.call("POST", f"/repos/{repo}/labels", {"name": name, "color": color, "description": desc})
            say(f"{name}: created")
        return 0
    raise APIError(f"unknown command {a.cmd}")


def parser():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--creds", default=os.environ.get("DMZ_AGENT_CREDS") or DEFAULT_CREDS)
    ap.add_argument("--profile", default=os.environ.get("DMZ_AGENT_PROFILE") or "agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("whoami")
    sub.add_parser("repos")

    def with_repo(p):
        p.add_argument("--repo", default=DEFAULT_REPO)
        return p

    def with_body(p):
        p.add_argument("--body")
        p.add_argument("--body-file")
        return p

    p = with_repo(sub.add_parser("list"))
    p.add_argument("--state", default="open", choices=["open", "closed", "all"])
    p.add_argument("--label", action="append", default=[])
    p = with_repo(sub.add_parser("show"))
    p.add_argument("number", type=int)
    p = with_body(with_repo(sub.add_parser("new")))
    p.add_argument("--title", required=True)
    p.add_argument("--label", action="append", default=[])
    p = with_body(with_repo(sub.add_parser("comment")))
    p.add_argument("number", type=int)
    p = with_body(with_repo(sub.add_parser("close")))
    p.add_argument("number", type=int)
    with_repo(sub.add_parser("labels-init"))
    sub.add_parser("check").add_argument("repos", nargs="*")
    return ap


def main(argv=None, opener=None, out=sys.stdout, err=sys.stderr):
    a = parser().parse_args(argv)
    try:
        creds = load_creds(a.creds, a.profile)
    except CredError as e:
        err.write(f"forgejo-issue: {e}\n")
        return 4
    cl = Client(creds, opener)
    try:
        return run(a, cl, out)
    except APIError as e:
        err.write(cl.redact(f"forgejo-issue: {e}") + "\n")
        return 1
    except OSError as e:
        err.write(cl.redact(f"forgejo-issue: {e}") + "\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
