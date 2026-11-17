#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""A small HTTPS client for dmzd-webbs, for the rig phase J (suite_j.py): the one-time code login with a cookie, form posts without following redirects, and a scraper that
reads the values a page form holds now. Stdlib only, no browser. The certificate is checked by its SHA-256 (the console prints it), never by a chain.
"""
import hashlib
import html.parser
import http.cookiejar
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Reply:
    def __init__(self, status, body, location=""):
        self.status, self.body, self.location = status, body, location


class Web:
    def __init__(self, host, port=8444, timeout=60):
        self.base = f"https://{host}:{port}"
        self.host, self.port, self.timeout = host, port, timeout
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPCookieProcessor(self.jar), urllib.request.HTTPSHandler(context=ctx))

    def fingerprint(self):
        """SHA-256 of the certificate the server presents, hex."""
        import socket
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as s:
            with ctx.wrap_socket(s, server_hostname=self.host) as t:
                return hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()

    def _do(self, req):
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return Reply(r.status, r.read().decode("utf-8", "replace"), r.headers.get("Location", ""))
        except urllib.error.HTTPError as ex:
            body = ex.read().decode("utf-8", "replace")
            return Reply(ex.code, body, ex.headers.get("Location", ""))

    def get(self, path):
        return self._do(urllib.request.Request(self.base + path))

    def post(self, path, data):
        body = urllib.parse.urlencode(data, doseq=True).encode()
        req = urllib.request.Request(self.base + path, data=body, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": self.base})
        return self._do(req)

    def login(self, code):
        """The one-time code: a 303 to / and a cookie."""
        r = self.post("/login", {"code": code})
        return r.status in (302, 303)


class _Form(html.parser.HTMLParser):
    """The current values of every named control: text and hidden inputs, checked checkboxes and radios, the selected option (the first when none is), textareas."""

    def __init__(self):
        super().__init__()
        self.values = {}
        self._select = None
        self._first = None
        self._chosen = False
        self._textarea = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("name"):
            kind = (a.get("type") or "text").lower()
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.values.setdefault(a["name"], a.get("value", "on") if kind == "checkbox" else a.get("value", ""))
                    if kind == "radio":
                        self.values[a["name"]] = a.get("value", "")
            elif kind not in ("submit", "button", "image", "file", "reset"):
                self.values[a["name"]] = a.get("value", "")
        elif tag == "select" and a.get("name"):
            self._select, self._first, self._chosen = a["name"], None, False
        elif tag == "option" and self._select:
            v = a.get("value", "")
            if self._first is None:
                self._first = v
            if "selected" in a and not self._chosen:
                self.values[self._select] = v
                self._chosen = True
        elif tag == "textarea" and a.get("name"):
            self._textarea = a["name"]
            self.values[self._textarea] = ""

    def handle_endtag(self, tag):
        if tag == "select" and self._select:
            if not self._chosen and self._first is not None:
                self.values[self._select] = self._first
            self._select = None
        elif tag == "textarea":
            self._textarea = None

    def handle_data(self, data):
        if self._textarea:
            self.values[self._textarea] += data


def form_values(page):
    """{name: value} of the controls in an HTML page, as the browser would submit them now."""
    p = _Form()
    p.feed(page)
    p.close()
    return p.values


def console_codes(text):
    """The codes dmzd-webbs prints at start: {"login": ..., "pair": ..., "fingerprint": ...} (absent ones are left out)."""
    out = {}
    for key, pat in (("login", r"one-time code:\s+(\S+)"), ("pair", r"pairing code \(for the other node\):\s+(\S+)"), ("fingerprint", r"certificate SHA-256:\s+([0-9a-f]{64})")):
        m = re.search(pat, text)
        if m:
            out[key] = m.group(1)
    return out


def listening(text):
    """The address from `dmzd-webbs is listening on https://ADDR/`, '' when not printed yet."""
    m = re.search(r"listening on https://(\S+?)/", text)
    return m.group(1) if m else ""
