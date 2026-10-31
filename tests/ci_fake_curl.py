#!/usr/bin/env python3
"""A fake curl for tests/test_ci_workflows.py: just enough of the Forgejo API for packaging/ci/release.sh.

State lives in $FAKE_STATE (state.json plus blobs/). Every call is appended to $FAKE_STATE/calls.log (the argv, and whether the config file carried the token),
so a test can prove the token never appears on a command line. Understood: -sS -L -K CFG -o FILE -w FMT -X METHOD -H ... --data-binary @FILE -F name=@FILE
--upload-file FILE and the URL (last argument)."""
import hashlib
import json
import os
import re
import sys
from urllib.parse import parse_qs, urlparse

STATE = os.environ["FAKE_STATE"]
SJ = os.path.join(STATE, "state.json")
TOKEN = os.environ.get("FAKE_TOKEN", "")


def load():
    if os.path.exists(SJ):
        with open(SJ) as fh:
            return json.load(fh)
    return {"next": 1, "releases": [], "generic": {}, "arch": [], "needs_token": True}


def save(s):
    with open(SJ, "w") as fh:
        json.dump(s, fh)


def blob(data):
    h = hashlib.sha256(data).hexdigest()
    os.makedirs(os.path.join(STATE, "blobs"), exist_ok=True)
    with open(os.path.join(STATE, "blobs", h), "wb") as fh:
        fh.write(data)
    return h


def read_blob(h):
    with open(os.path.join(STATE, "blobs", h), "rb") as fh:
        return fh.read()


def main(argv):
    a = argv[1:]
    cfg = out = fmt = method = data = form = upload = None
    i = 0
    while i < len(a) - 1:
        x = a[i]
        if x == "-K": cfg = a[i + 1]; i += 2
        elif x == "-o": out = a[i + 1]; i += 2
        elif x == "-w": fmt = a[i + 1]; i += 2
        elif x == "-X": method = a[i + 1]; i += 2
        elif x == "-H": i += 2
        elif x == "--data-binary": data = a[i + 1]; i += 2
        elif x == "-F": form = a[i + 1]; i += 2
        elif x == "--upload-file": upload = a[i + 1]; i += 2
        else: i += 1
    url = a[-1]
    token_seen = False
    if cfg and os.path.exists(cfg):
        token_seen = TOKEN != "" and TOKEN in open(cfg).read()
    os.makedirs(STATE, exist_ok=True)
    with open(os.path.join(STATE, "calls.log"), "a") as fh:
        fh.write(json.dumps({"argv": argv[1:], "token_in_config": token_seen}) + "\n")
    s = load()
    code, body = reply(s, method or "GET", url, token_seen, data, form, upload)
    save(s)
    if out:
        with open(out, "wb") as fh:
            fh.write(body if isinstance(body, bytes) else json.dumps(body).encode())
    if fmt:
        sys.stdout.write(str(code))
    return 0


def reply(s, m, url, authed, data, form, upload):
    u = urlparse(url)
    p, q = u.path, parse_qs(u.query)
    if s["needs_token"] and not authed and "/api/" in p:
        return 401, {"message": "token required"}
    r = re.match(r"^/api/v1/repos/[^/]+/[^/]+/releases(?:/(\d+|tags/[^/]+))?(?:/(assets)(?:/(\d+))?)?$", p)
    if r:
        sel, assets, aid = r.group(1), r.group(2), r.group(3)
        rels = s["releases"]
        if sel is None and m == "GET":
            page = int(q.get("page", ["1"])[0]); per = int(q.get("per_page", ["50"])[0])
            return 200, [public(x) for x in rels[(page - 1) * per: page * per]]
        if sel is None and m == "POST":
            d = json.load(open(data[1:]))
            rel = {"id": s["next"], "assets": [], **d}
            s["next"] += 1
            rels.append(rel)
            return 201, public(rel)
        if sel and sel.startswith("tags/"):
            for x in rels:
                if x["tag_name"] == sel[5:] and not x["draft"]:
                    return 200, public(x)
            return 404, {"message": "not found"}
        rel = next((x for x in rels if str(x["id"]) == sel), None)
        if rel is None:
            return 404, {"message": "not found"}
        if not assets and m == "PATCH":
            rel.update(json.load(open(data[1:])))
            return 200, public(rel)
        if assets and aid is None and m == "GET":
            return 200, [{"id": x["id"], "name": x["name"], "size": x["size"]} for x in rel["assets"]]
        if assets and aid is None and m == "POST":
            path = form.split("=@", 1)[1]
            content = open(path, "rb").read()
            name = q["name"][0]
            if any(x["name"] == name for x in rel["assets"]):
                return 409, {"message": "exists"}
            rel["assets"].append({"id": s["next"], "name": name, "size": len(content), "blob": blob(content)})
            s["next"] += 1
            return 201, {"name": name}
        if assets and aid and m == "DELETE":
            rel["assets"] = [x for x in rel["assets"] if str(x["id"]) != aid]
            return 204, b""
    r = re.match(r"^/dl/(\d+)/(.+)$", p)
    if r:
        rel = next(x for x in s["releases"] if str(x["id"]) == r.group(1))
        for x in rel["assets"]:
            if x["name"] == r.group(2):
                return 200, read_blob(x["blob"])
        return 404, b""
    r = re.match(r"^/api/packages/[^/]+/generic/([^/]+)/([^/]+)/(.+)$", p)
    if r:
        key = "/".join(r.groups())
        if m == "PUT":
            if key in s["generic"]:
                return 409, {"message": "exists"}
            s["generic"][key] = blob(open(upload, "rb").read())
            return 201, b""
        if m == "GET":
            return (200, read_blob(s["generic"][key])) if key in s["generic"] else (404, b"")
        if m == "DELETE":
            s["generic"].pop(key, None)
            return 204, b""
    r = re.match(r"^/api/packages/[^/]+/arch/([^/]+)$", p)
    if r and m == "PUT":
        content = open(upload, "rb").read()
        h = hashlib.sha256(content).hexdigest()
        if h in [x["sha"] for x in s["arch"]]:
            return 409, {"message": "exists"}
        s["arch"].append({"repo": r.group(1), "sha": h, "name": os.path.basename(upload)})
        return 201, b""
    return 404, {"message": "unknown " + m + " " + p}


def public(rel):
    base = os.environ.get("FAKE_BASE", "http://fake.invalid")
    d = {k: v for k, v in rel.items() if k != "assets"}
    d["assets"] = [{"id": x["id"], "name": x["name"], "size": x["size"],
                    "browser_download_url": "%s/dl/%s/%s" % (base, rel["id"], x["name"])} for x in rel["assets"]]
    return d


if __name__ == "__main__":
    sys.exit(main(sys.argv))
