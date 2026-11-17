# SPDX-License-Identifier: GPL-2.0-only
"""A real dmzd-webbs process, driven over HTTPS like a browser (tests/rig/webbsclient.py): log in with the one-time code, read the form, post a standalone and a paired-less
VIP-HA draft, save, and validate the file it wrote with the real `dmzctl validate`. The Go tests drive the handler in process; this one starts the binary the admin runs, so what
the console prints, the certificate, the cookie, the origin check and the file on disk are all the real ones. Needs Go (it builds both programs); skipped without it.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import webbsclient as W  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(shutil.which("go"), "needs Go to build dmzd-webbs and dmzctl")
class Smoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="webbs-smoke-")
        os.chmod(cls.tmp, 0o755)       # as root (a CI container) the program runs as `nobody`: dmzd-webbs refuses root
        cls.bin = os.path.join(cls.tmp, "bin")
        os.makedirs(cls.bin)
        for name in ("dmzd-webbs", "dmzctl"):
            subprocess.run(["go", "build", "-o", os.path.join(cls.bin, name), f"./cmd/{name}"], cwd=ROOT, check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def start(self):
        out = tempfile.mkdtemp(dir=self.tmp)
        home = tempfile.mkdtemp(dir=self.tmp)
        drop = None
        if os.geteuid() == 0:
            for d in (out, home):
                os.chown(d, 65534, 65534)

            def drop():
                os.setgid(65534)
                os.setuid(65534)
        port = free_port()
        p = subprocess.Popen([os.path.join(self.bin, "dmzd-webbs"), "--listen", f"127.0.0.1:{port}", "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             env=dict(os.environ, HOME=home), preexec_fn=drop)
        buf = []
        threading.Thread(target=lambda: [buf.append(ln) for ln in p.stdout], daemon=True).start()
        t0 = time.time()
        while time.time() - t0 < 20 and "one-time code" not in "".join(buf):
            time.sleep(0.2)
        self.addCleanup(p.terminate)
        text = "".join(buf)
        codes = W.console_codes(text)
        self.assertIn("login", codes, text)
        w = W.Web("127.0.0.1", port)
        self.assertEqual(w.fingerprint(), codes["fingerprint"], "the listener presents the fingerprint the console prints")
        return w, codes, out

    def validate(self, path):
        r = subprocess.run([os.path.join(self.bin, "dmzctl"), "validate", path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_standalone_draft_is_written_and_validates(self):
        w, codes, out = self.start()
        self.assertFalse(W.Web("127.0.0.1", w.port).login("not-the-code"), "a wrong code is not a login")
        self.assertTrue(w.login(codes["login"]))
        self.assertFalse(W.Web("127.0.0.1", w.port).login(codes["login"]), "the code works once")
        page = w.get("/")
        self.assertEqual(page.status, 200)
        v = W.form_values(page.body)
        v.update({"topology": "standalone", "hostname": "smoke", "wan_mac": "aa:bb:cc:00:00:01", "lan_mac": "aa:bb:cc:00:00:02",
                  "wan_base": "203.0.113.0/29", "wan_gateway": "203.0.113.1"})
        d = w.post("/draft", v)
        self.assertEqual(d.status, 200)
        self.assertNotIn("Not valid yet", d.body, re.sub("<[^>]+>", " ", d.body)[:400])
        s = w.post("/save", v)
        self.assertIn(s.status, (200, 302, 303))
        path = os.path.join(out, "gateway.yml")
        self.assertTrue(os.path.exists(path), os.listdir(out))
        text = open(path).read()
        self.assertIn("hostname: smoke", text)
        self.assertIn("schema_version: 2", text)
        self.validate(path)

    def test_a_vip_pair_draft_is_written_and_validates(self):
        w, codes, out = self.start()
        self.assertTrue(w.login(codes["login"]))
        v = W.form_values(w.get("/").body)
        v.update({"topology": "vip-ha", "hostname": "fw1", "wan_mac": "aa:bb:cc:00:00:01", "lan_mac": "aa:bb:cc:00:00:02", "ha_mac": "aa:bb:cc:00:00:03",
                  "wan_mode": "static", "wan_base": "203.0.113.0/29", "wan_gateway": "203.0.113.1", "wan_address_host": "2", "vip_wan_host": "3", "role": "primary"})
        d = w.post("/draft", v)
        self.assertEqual(d.status, 200)
        self.assertNotIn("Not valid yet", d.body, re.sub("<[^>]+>", " ", d.body)[:400])
        self.assertEqual(w.post("/save", v).status in (200, 302, 303), True)
        path = os.path.join(out, "gateway.yml")
        self.assertTrue(os.path.exists(path))
        self.assertIn("role: primary", open(path).read())
        self.validate(path)


if __name__ == "__main__":
    unittest.main()
