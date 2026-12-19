"""tools/forgejo-issue.py: issues as messages between agent sessions; the token is never printed."""
import importlib.util
import io
import json
import os
import tempfile
import unittest
import urllib.error

_p = os.path.join(os.path.dirname(__file__), "..", "tools", "forgejo-issue.py")
_s = importlib.util.spec_from_file_location("forgejo_issue", _p)
fi = importlib.util.module_from_spec(_s)
_s.loader.exec_module(fi)

TOKEN = "s3cr3t-token-value-0123456789"


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Fake:
    """Answers by (method, path without query); records every request."""

    def __init__(self, routes):
        self.routes, self.seen = routes, []

    def __call__(self, req, timeout=None):
        path = req.full_url.split("/api/v1", 1)[1].split("?", 1)[0]
        self.seen.append((req.get_method(), path, req.headers.get("Authorization"), json.loads(req.data) if req.data else None))
        v = self.routes.get((req.get_method(), path))
        if isinstance(v, Exception):
            raise v
        if v is None:
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, io.BytesIO(b'{"message":"not found"}'))
        return Resp(json.dumps(v).encode())


def creds_file(d, mode=0o600, token=TOKEN, url="https://git.example.net"):
    p = os.path.join(d, "c.ini")
    with open(p, "w") as f:
        f.write(f"[agent]\nurl = {url}\norg = Firewallers\nuser = bot\ntoken = {token}\n")
    os.chmod(p, mode)
    return p


def run(argv, routes):
    with tempfile.TemporaryDirectory() as d:
        fake, out, err = Fake(routes), io.StringIO(), io.StringIO()
        rc = fi.main(["--creds", creds_file(d)] + argv, opener=fake, out=out, err=err)
        return rc, out.getvalue(), err.getvalue(), fake


class Creds(unittest.TestCase):
    def test_refused_files_name_no_value(self):
        cases = [  # (mode, token, url, exit, message part)
            (0o644, TOKEN, "https://x", 4, "mode 0644"),
            (0o600, "", "https://x", 4, "empty token"),
            (0o600, TOKEN, "http://x", 4, "must be https"),
        ]
        for mode, token, url, code, part in cases:
            with self.subTest(part=part), tempfile.TemporaryDirectory() as d:
                err = io.StringIO()
                rc = fi.main(["--creds", creds_file(d, mode, token, url), "whoami"], opener=Fake({}), out=io.StringIO(), err=err)
                self.assertEqual(rc, code)
                self.assertIn(part, err.getvalue())
                self.assertNotIn(TOKEN, err.getvalue())

    def test_missing_file(self):
        err = io.StringIO()
        self.assertEqual(fi.main(["--creds", "/nonexistent/c.ini", "whoami"], out=io.StringIO(), err=err), 4)


class Commands(unittest.TestCase):
    def test_whoami_sends_the_token_in_the_header_only(self):
        rc, out, err, fake = run(["whoami"], {("GET", "/user"): {"login": "bot"}, ("GET", "/user/orgs"): [{"username": "Firewallers"}]})
        self.assertEqual(rc, 0)
        self.assertIn("bot on https://git.example.net; a member of Firewallers", out)
        self.assertEqual({s[2] for s in fake.seen}, {"token " + TOKEN})
        self.assertNotIn(TOKEN, out + err)

    def test_a_server_error_that_echoes_the_token_is_redacted(self):
        boom = urllib.error.HTTPError("u", 401, "no", {}, io.BytesIO(("bad token " + TOKEN).encode()))
        rc, out, err, _ = run(["whoami"], {("GET", "/user"): boom})
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 401", err)
        self.assertIn("<token>", err)
        self.assertNotIn(TOKEN, out + err)

    def test_a_repository_outside_the_organization_is_refused(self):
        rc, _, err, fake = run(["list", "--repo", "Someone/else"], {})
        self.assertEqual(rc, 1)
        self.assertIn("not a repository of Firewallers", err)
        self.assertEqual(fake.seen, [])

    def test_new_resolves_labels_and_posts_to_the_repository(self):
        routes = {("GET", "/repos/Firewallers/dmzd-security/labels"): [{"name": "agent-msg", "id": 7}],
                  ("GET", "/orgs/Firewallers/labels"): [{"name": "blocking", "id": 9}],
                  ("POST", "/repos/Firewallers/dmzd-security/issues"): {"number": 3, "html_url": "https://git.example.net/i/3"}}
        rc, out, _, fake = run(["new", "--repo", "Firewallers/dmzd-security", "--title", "t", "--body", "b",
                                "--label", "agent-msg", "--label", "blocking"], routes)
        self.assertEqual(rc, 0)
        self.assertIn("#3 https://git.example.net/i/3", out)
        self.assertEqual(fake.seen[-1][3], {"title": "t", "body": "b", "labels": [7, 9]})

    def test_an_unknown_label_is_refused_before_posting(self):
        routes = {("GET", "/repos/Firewallers/dmzd/labels"): [], ("GET", "/orgs/Firewallers/labels"): []}
        rc, _, err, fake = run(["new", "--title", "t", "--body", "b", "--label", "nope"], routes)
        self.assertEqual(rc, 1)
        self.assertIn("no label nope", err)
        self.assertNotIn("POST", [s[0] for s in fake.seen])

    def test_close_comments_first(self):
        routes = {("POST", "/repos/Firewallers/dmzd/issues/4/comments"): {"html_url": "c"},
                  ("PATCH", "/repos/Firewallers/dmzd/issues/4"): {"number": 4}}
        rc, out, _, fake = run(["close", "4", "--body", "fixed in abc123"], routes)
        self.assertEqual(rc, 0)
        self.assertEqual([s[0] for s in fake.seen], ["POST", "PATCH"])
        self.assertEqual(fake.seen[1][3], {"state": "closed"})

    def test_labels_init_creates_only_the_missing(self):
        have = [{"name": "agent-msg", "id": 1}]
        routes = {("GET", "/repos/Firewallers/dmzd/labels"): have, ("POST", "/repos/Firewallers/dmzd/labels"): {"id": 2}}
        rc, out, _, fake = run(["labels-init"], routes)
        self.assertEqual(rc, 0)
        self.assertIn("agent-msg: there", out)
        self.assertEqual(len([s for s in fake.seen if s[0] == "POST"]), len(fi.AGENT_LABELS) - 1)


if __name__ == "__main__":
    unittest.main()
