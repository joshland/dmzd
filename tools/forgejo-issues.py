#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Issues on git.ashbyte.com for Firewallers/dmzd and Firewallers/dmzd-security, as the joshuabot account (docs/dev/ISSUES.md).

    forgejo-issues.py [--repo dmzd|dmzd-security] list [--state open|closed|all] [--label NAME]
    forgejo-issues.py [--repo ...] show N                       the issue and its comments
    forgejo-issues.py [--repo ...] comment N (--body-file F | -)  a comment; the body from a file or stdin
    forgejo-issues.py [--repo ...] open --title T (--body-file F | -) [--label NAME ...]
    forgejo-issues.py [--repo ...] label N NAME [NAME ...]      add labels (they must exist: `labels`)
    forgejo-issues.py [--repo ...] unlabel N NAME
    forgejo-issues.py [--repo ...] close N | reopen N
    forgejo-issues.py [--repo ...] labels                       the repository's labels
    forgejo-issues.py [--repo ...] new-label NAME COLOR [--description D]

The credentials are credentials/joshuabot.ini, profile [agent] (url, org, token), or another account's with --credentials FILE and --profile NAME
(the UI developer's session: its own file); the token is read only by this process, sent only in the Authorization header, never printed. dmzd is public: what is written
there is public. Field details (domains, user names, addresses, exported configs) go only into dmzd-security, or as an anonymized export
(`dmzctl config export --anonymize`, R-CLI-118). Every write prints what it did and the issue's URL.
"""
import argparse
import configparser
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CRED = os.path.join(HERE, "..", "credentials", "joshuabot.ini")
REPOS = ("dmzd", "dmzd-security")


class API:
    def __init__(self, repo, cred=CRED, profile="agent"):
        c = configparser.ConfigParser()
        if not c.read(cred) or profile not in c:
            sys.exit(f"no profile [{profile}] in {cred}")
        p = c[profile]
        if os.stat(cred).st_mode & 0o077:
            sys.exit(f"{cred} must be mode 0600")
        self.base = p.get("url", "https://git.ashbyte.com").rstrip("/") + "/api/v1"
        self._token = p["token"]
        self.repo = f"{p.get('org', 'Firewallers')}/{repo}"
        self.web = p.get("url", "https://git.ashbyte.com").rstrip("/") + "/" + self.repo

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": "token " + self._token, "Content-Type": "application/json", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            msg = e.read().decode(errors="replace")[:300].replace(self._token, "<token>")
            sys.exit(f"{method} {path}: HTTP {e.code}: {msg}")

    def r(self, path=""):
        return f"/repos/{self.repo}{path}"

    def label_ids(self, names):
        have = {l["name"]: l["id"] for l in self.call("GET", self.r("/labels?limit=100"))}
        missing = [n for n in names if n not in have]
        if missing:
            sys.exit(f"no such label(s) {missing}; known: {sorted(have)}")
        return [have[n] for n in names]


def body_of(a):
    if a.body_file == "-":
        b = sys.stdin.read()
    else:
        with open(a.body_file, encoding="utf-8") as f:
            b = f.read()
    if not b.strip():
        sys.exit("empty body")
    return b


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", choices=REPOS, default="dmzd")
    ap.add_argument("--credentials", default=CRED, help="an ini file with url, org and token (mode 0600)")
    ap.add_argument("--profile", default="agent", help="its section")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list")
    p.add_argument("--state", choices=("open", "closed", "all"), default="open")
    p.add_argument("--label")
    sub.add_parser("show").add_argument("n", type=int)
    p = sub.add_parser("comment")
    p.add_argument("n", type=int)
    p.add_argument("--body-file", required=True)
    p = sub.add_parser("open")
    p.add_argument("--title", required=True)
    p.add_argument("--body-file", required=True)
    p.add_argument("--label", action="append", default=[])
    p = sub.add_parser("label")
    p.add_argument("n", type=int)
    p.add_argument("names", nargs="+")
    p = sub.add_parser("unlabel")
    p.add_argument("n", type=int)
    p.add_argument("name")
    sub.add_parser("close").add_argument("n", type=int)
    sub.add_parser("reopen").add_argument("n", type=int)
    sub.add_parser("labels")
    p = sub.add_parser("new-label")
    p.add_argument("name")
    p.add_argument("color", help="hex, e.g. d73a4a")
    p.add_argument("--description", default="")
    a = ap.parse_args(argv[1:])
    api = API(a.repo, a.credentials, a.profile)

    if a.cmd == "list":
        q = {"state": a.state, "type": "issues", "limit": "50"}
        if a.label:
            q["labels"] = a.label
        for i in api.call("GET", api.r("/issues?" + urllib.parse.urlencode(q))):
            labels = ",".join(l["name"] for l in i.get("labels") or [])
            print(f"#{i['number']:<4} {i['state']:<6} {i['updated_at'][:16]}  {i['user']['login']:<12} [{labels}] {i['title']}")
    elif a.cmd == "show":
        i = api.call("GET", api.r(f"/issues/{a.n}"))
        labels = ", ".join(l["name"] for l in i.get("labels") or [])
        print(f"#{i['number']} {i['title']}\n{i['state']}  by {i['user']['login']}  {i['created_at']}  labels: {labels or '-'}\n{i['html_url']}\n")
        print(i.get("body") or "(no text)")
        for c in api.call("GET", api.r(f"/issues/{a.n}/comments")):
            print(f"\n--- {c['user']['login']}  {c['created_at']}\n{c['body']}")
    elif a.cmd == "comment":
        c = api.call("POST", api.r(f"/issues/{a.n}/comments"), {"body": body_of(a)})
        print(f"commented on #{a.n}: {c['html_url']}")
    elif a.cmd == "open":
        body = {"title": a.title, "body": body_of(a)}
        if a.label:
            body["labels"] = api.label_ids(a.label)
        i = api.call("POST", api.r("/issues"), body)
        print(f"opened #{i['number']}: {i['html_url']}")
    elif a.cmd == "label":
        api.call("POST", api.r(f"/issues/{a.n}/labels"), {"labels": api.label_ids(a.names)})
        print(f"labelled #{a.n}: {', '.join(a.names)}")
    elif a.cmd == "unlabel":
        lid = api.label_ids([a.name])[0]
        api.call("DELETE", api.r(f"/issues/{a.n}/labels/{lid}"))
        print(f"removed {a.name} from #{a.n}")
    elif a.cmd in ("close", "reopen"):
        i = api.call("PATCH", api.r(f"/issues/{a.n}"), {"state": "closed" if a.cmd == "close" else "open"})
        print(f"{a.cmd}d #{a.n}: {i['html_url']}" if a.cmd == "close" else f"reopened #{a.n}: {i['html_url']}")
    elif a.cmd == "labels":
        for l in api.call("GET", api.r("/labels?limit=100")):
            print(f"{l['name']:<20} #{l['color']}  {l.get('description') or ''}")
    elif a.cmd == "new-label":
        l = api.call("POST", api.r("/labels"), {"name": a.name, "color": "#" + a.color.lstrip("#"), "description": a.description})
        print(f"label {l['name']} created in {api.repo}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
