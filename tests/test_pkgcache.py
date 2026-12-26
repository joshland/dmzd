# SPDX-License-Identifier: GPL-2.0-only
"""The package cache for Arch, Debian and Fedora: tools/arch-pkgcache-setup.sh (the server's generated nginx configuration, one file per distribution) and the
clients tools/debian-apt-use-cache.sh and tools/fedora-dnf-use-cache.sh on a fake /etc (apply, a second run, --remove)."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "tools", "arch-pkgcache-setup.sh")
APT = os.path.join(ROOT, "tools", "debian-apt-use-cache.sh")
DNF = os.path.join(ROOT, "tools", "fedora-dnf-use-cache.sh")

TRIXIE_SOURCES = """Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://deb.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
"""
REGISTRY = "deb [signed-by=/etc/apt/keyrings/dmzd-testing.gpg] https://git.ashbyte.com/api/packages/Firewallers/debian dmzd-testing main\n"


def server(*args):
    d = tempfile.mkdtemp()
    try:
        return subprocess.run(["bash", SERVER, "--cache-dir", d, "--allow-rootfs", "--print-config", *args], capture_output=True, text=True, timeout=60)
    finally:
        shutil.rmtree(d)


class Server(unittest.TestCase):
    def test_nginx_serves_debian_and_fedora_beside_arch(self):
        r = server()
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("upstream deb0 { server deb.debian.org:443;", out)
        self.assertIn("upstream fed0 { server dl.fedoraproject.org:443;", out)
        locs = re.findall(r"^\s*location (.+?) \{", out, re.M)
        # the regexes are quoted (nginx refuses a bare one with braces), and Debian and Fedora come before the Arch package location
        self.assertIn('~ "^/fedora/.*(\\.rpm$|/repodata/[0-9a-f]{32,}-)"', locs)
        # nginx tries the regex locations in file order (server.d/ alphabetical, so Arch's first): Arch's package regex must never
        # take a Debian or Fedora path
        arch = '~ "\\.pkg\\.tar\\.(zst|xz|gz|bz2)(\\.sig)?$"'
        self.assertIn(arch, locs)
        for path in ("/debian/pool/main/b/base-files/base-files_13.8_amd64.deb", "/fedora/updates/45/Everything/x86_64/Packages/s/setup-2.15-1.fc45.noarch.rpm",
                     "/fedora/updates/45/Everything/x86_64/repodata/" + "a" * 64 + "-primary.xml.zst"):
            self.assertIsNone(re.search(arch[3:-1], path), path)
        # the Fedora mirror's own path replaces /fedora; Debian's path is the client's
        self.assertIn("proxy_pass https://fed0/pub/fedora/linux$fedora_path;", out)
        self.assertIn("proxy_pass https://deb0$request_uri;", out)

    def test_only_immutable_files_are_cached(self):
        out = server().stdout
        blocks = re.findall(r"location (\S+ \"[^\"]+\"|\S+) \{(.*?)\n\}", out, re.S)
        cached = {loc for loc, body in blocks if "proxy_cache pkgcache;" in body}
        raw = {loc for loc, body in blocks if "proxy_cache off;" in body}
        self.assertIn('~ "^/debian(-security)?/.*(\\.u?deb$|/by-hash/)"', cached)
        self.assertIn('~ "^/debian(-security)?/"', raw)   # Release, InRelease, Packages: always fresh
        self.assertIn('~ "^/fedora/"', raw)               # repomd.xml: always fresh

    def test_fallback_mirrors_chain_on_a_404(self):
        out = server("--debian-mirror", "https://ftp.de.debian.org", "--debian-mirror", "https://deb.debian.org").stdout
        self.assertIn("error_page 404 410 500 502 503 504 = @debpkg1;", out)
        self.assertIn("location @debpkg1 {", out)

    def test_every_distribution_has_fallback_mirrors_by_default(self):
        # one unreachable default mirror answered every /fedora/ request with a 502 (2026-12-26): each distribution has 2 or 3
        out = server().stdout
        ups = re.findall(r"^\s*upstream (\w+?)\d+ \{ server ([^:]+):", out, re.M)
        hosts = {k: [h for kk, h in ups if kk == k] for k in ("mirror", "deb", "fed")}
        self.assertEqual(hosts["mirror"], ["geo.mirror.pkgbuild.com", "fastly.mirror.pkgbuild.com", "london.mirror.pkgbuild.com"])
        self.assertEqual(hosts["deb"], ["deb.debian.org", "cdn-aws.deb.debian.org"])
        self.assertEqual(hosts["fed"], ["dl.fedoraproject.org", "mirrors.kernel.org", "mirror.math.princeton.edu"])
        for chain in ("pkg", "raw", "debpkg", "debraw", "fedpkg", "fedraw"):
            self.assertIn(f"location @{chain}1 {{", out)
        self.assertIn("location @fedpkg2 {", out)
        self.assertIn("proxy_pass https://fed1/fedora$fedora_path;", out)          # kernel.org keeps its /fedora
        self.assertIn("proxy_pass https://fed0/pub/fedora/linux$fedora_path;", out)

    def test_at_most_three_mirrors_per_distribution(self):
        for opt, urls in (("--mirror", "https://m%d.example"), ("--debian-mirror", "https://d%d.example"), ("--fedora-mirror", "https://f%d.example/fedora")):
            args = [a for i in range(4) for a in (opt, urls % i)]
            r = server(*args)
            self.assertNotEqual(r.returncode, 0, opt)
            self.assertIn(f"at most 3 {opt}", r.stderr)
            self.assertEqual(server(*args[:6]).returncode, 0, opt)

    def test_arch_only_is_still_possible(self):
        out = server("--no-debian", "--no-fedora").stdout
        self.assertNotIn("deb0", out)
        self.assertNotIn("fedora_path", out)

    def test_one_file_per_distribution(self):
        out = server().stdout
        files = re.findall(r"^### (\S+)$", out, re.M)
        self.assertEqual([os.path.basename(os.path.dirname(f)) + "/" + os.path.basename(f) for f in files[1:-1]],
                         ["http.d/arch.conf", "server.d/arch.conf", "http.d/debian.conf", "server.d/debian.conf",
                          "http.d/fedora.conf", "server.d/fedora.conf"])
        main = out.split("### ")[1]
        self.assertIn("include http.d/*.conf;", main)      # relative: the configuration can be tested from a staging directory
        self.assertIn("include server.d/*.conf;", main)
        self.assertIn("add_header X-Pkgcache-Mirror $pkgcache_mirror always;", main)
        self.assertNotRegex(main, r"(?m)^\s*upstream ")      # the upstreams are in http.d/

    def test_squid_is_refused_with_a_reason(self):
        r = server("--backend", "squid")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("squid was removed", r.stderr)

    def test_config_only_is_idempotent_and_drops_a_distribution(self):
        d = tempfile.mkdtemp()
        try:
            env = dict(os.environ, PKGCACHE_CONF_DIR=os.path.join(d, "etc"), PKGCACHE_UNIT=os.path.join(d, "pkgcache.service"))
            run = lambda *a: subprocess.run(["bash", SERVER, "--cache-dir", os.path.join(d, "c"), "--allow-rootfs", "--config-only", *a],
                                            capture_output=True, text=True, timeout=60, env=env)
            first = run()
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout.count("wrote"), 8)   # nginx.conf, 2 files x 3 distributions, the unit
            snap = {f: open(os.path.join(r, f)).read() for r, _, fs in os.walk(d) for f in fs}
            again = run()
            self.assertNotIn("wrote", again.stdout)
            self.assertIn("unchanged", again.stdout)
            self.assertEqual({f: open(os.path.join(r, f)).read() for r, _, fs in os.walk(d) for f in fs}, snap)
            drop = run("--no-fedora")
            self.assertIn("removed", drop.stdout)
            self.assertEqual(sorted(os.listdir(os.path.join(d, "etc", "server.d"))), ["arch.conf", "debian.conf"])
            self.assertIn("unchanged: " + env["PKGCACHE_UNIT"], drop.stdout)   # the unit did not change: no restart
        finally:
            shutil.rmtree(d)

    def test_check_names_a_cache_that_does_not_answer(self):
        r = subprocess.run(["bash", SERVER, "--check", "--server", "http://127.0.0.1:1", "--no-debian", "--no-fedora"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1)
        self.assertIn("arch             FAIL  the cache did not answer", r.stdout)
        self.assertIn("is pkgcache.service running", r.stderr)

    def test_a_debian_mirror_is_a_bare_host(self):
        r = server("--debian-mirror", "https://ftp.de.debian.org/debian")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bare host", r.stderr)


class AptClient(unittest.TestCase):
    def setUp(self):
        self.etc = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.etc, "sources.list.d"))
        self.write("sources.list.d/debian.sources", TRIXIE_SOURCES)
        self.write("sources.list", "deb https://ftp.de.debian.org/debian/ trixie main\n# deb http://old.example/debian trixie main\n")
        self.write("sources.list.d/dmzd-testing.list", REGISTRY)
        self.before = self.snapshot()

    def tearDown(self):
        shutil.rmtree(self.etc)

    def write(self, rel, text):
        with open(os.path.join(self.etc, rel), "w") as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.etc, rel)) as f:
            return f.read()

    def snapshot(self):
        out = {}
        for d, _, files in os.walk(self.etc):
            for f in files:
                p = os.path.join(d, f)
                out[os.path.relpath(p, self.etc)] = open(p).read()
        return out

    def run_apt(self, *args):
        return subprocess.run(["bash", APT, *args], capture_output=True, text=True, timeout=60, env=dict(os.environ, APT_ETC=self.etc))

    def test_debian_sources_go_through_the_cache_first(self):
        r = self.run_apt("--server", "http://cache1:3142/", "--server", "http://cache2:3142", "--no-test")
        self.assertEqual(r.returncode, 0, r.stderr)
        lst = os.path.join(self.etc, "pkgcache")
        self.assertIn(f"URIs: mirror+file:{lst}/debian.list\n", self.read("sources.list.d/debian.sources"))
        self.assertIn(f"URIs: mirror+file:{lst}/debian-security.list\n", self.read("sources.list.d/debian.sources"))
        self.assertTrue(self.read("sources.list").startswith(f"deb mirror+file:{lst}/debian.list trixie main\n"))
        self.assertIn("# deb http://old.example/debian", self.read("sources.list"))   # a comment stays a comment
        # the caches in order, then the sources' own mirrors; priorities keep that order (apt shuffles one priority)
        lines = [ln for ln in self.read("pkgcache/debian.list").splitlines() if not ln.startswith("#")]
        self.assertEqual(lines[:2], ["http://cache1:3142/debian\tpriority:1", "http://cache2:3142/debian\tpriority:2"])
        self.assertEqual(set(lines[2:]), {"http://deb.debian.org/debian\tpriority:90", "https://ftp.de.debian.org/debian\tpriority:90"})

    def test_the_dmzd_registry_is_not_a_debian_mirror(self):
        self.run_apt("--server", "http://cache1:3142", "--no-test")
        self.assertEqual(self.read("sources.list.d/dmzd-testing.list"), REGISTRY)
        self.assertFalse(os.path.exists(os.path.join(self.etc, "sources.list.d", "dmzd-testing.list.pkgcache-orig")))
        self.assertNotIn("git.ashbyte.com", self.read("pkgcache/debian.list"))

    def test_twice_changes_nothing_and_remove_restores_every_byte(self):
        self.run_apt("--server", "http://cache1:3142", "--no-test")
        first = self.snapshot()
        r = self.run_apt("--server", "http://cache1:3142", "--no-test")
        self.assertIn("already as wanted", r.stdout)
        self.assertEqual(self.snapshot(), first)
        r = self.run_apt("--remove")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.snapshot(), self.before)

    def test_a_cloud_image_mirror_list_is_routed_through_the_cache(self):
        # Debian's cloud images: URIs: mirror+file:///etc/apt/mirrors/debian.list (found on the bed's Debian 13 guest, 2026-12-15)
        os.makedirs(os.path.join(self.etc, "mirrors"))
        self.write("mirrors/debian.list", "https://deb.debian.org/debian\n")
        self.write("mirrors/debian-security.list", "https://deb.debian.org/debian-security\n")
        m = os.path.join(self.etc, "mirrors")
        self.write("sources.list.d/debian.sources", TRIXIE_SOURCES.replace("http://deb.debian.org/debian-security", f"mirror+file://{m}/debian-security.list")
                   .replace("http://deb.debian.org/debian\n", f"mirror+file://{m}/debian.list\n"))
        os.remove(os.path.join(self.etc, "sources.list"))
        before = self.snapshot()
        r = self.run_apt("--server", "http://cache1:3142", "--no-test")
        self.assertEqual(r.returncode, 0, r.stderr)
        lst = os.path.join(self.etc, "pkgcache")
        text = self.read("sources.list.d/debian.sources")
        self.assertIn(f"URIs: mirror+file:{lst}/debian.list\n", text)
        self.assertIn(f"URIs: mirror+file:{lst}/debian-security.list\n", text)
        self.assertIn("https://deb.debian.org/debian-security\tpriority:90", self.read("pkgcache/debian-security.list"))
        self.assertEqual(self.read("mirrors/debian.list"), "https://deb.debian.org/debian\n")   # the image's own list is not touched
        self.run_apt("--remove")
        self.assertEqual(self.snapshot(), before)

    def test_dry_run_changes_nothing(self):
        r = self.run_apt("--server", "http://cache1:3142", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("mirror+file:", r.stdout)
        self.assertEqual(self.snapshot(), self.before)

    def test_no_debian_source_is_refused(self):
        self.write("sources.list", "deb http://archive.ubuntu.com/ubuntu noble main\n")
        os.remove(os.path.join(self.etc, "sources.list.d", "debian.sources"))
        r = self.run_apt("--server", "http://cache1:3142", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no Debian source", r.stderr)

    def test_a_server_with_a_path_is_refused(self):
        r = self.run_apt("--server", "http://cache1:3142/debian", "--dry-run")
        self.assertNotEqual(r.returncode, 0)


class DnfClient(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_dnf(self, *args):
        return subprocess.run(["bash", DNF, *args], capture_output=True, text=True, timeout=60, env=dict(os.environ, DNF_OVERRIDE_DIR=self.dir))

    def test_fedora_and_updates_use_the_cache_then_a_public_mirror(self):
        r = self.run_dnf("--server", "http://cache1:3142", "--no-test")
        self.assertEqual(r.returncode, 0, r.stderr)
        text = open(os.path.join(self.dir, "90-pkgcache.repo")).read()
        self.assertIn("[fedora]\nbaseurl=http://cache1:3142/fedora/releases/$releasever/Everything/$basearch/os/ "
                      "https://dl.fedoraproject.org/pub/fedora/linux/releases/$releasever/Everything/$basearch/os/\nmetalink=\n", text)
        self.assertIn("[updates]\nbaseurl=http://cache1:3142/fedora/updates/$releasever/Everything/$basearch/ ", text)
        self.assertEqual(text.count("metalink=\n"), 2)   # a metalink would pick a mirror and bypass the cache

    def test_cache_only_disables_the_other_repositories(self):
        repos = os.path.join(self.dir, "repos")
        os.makedirs(repos)
        for name, text in (("fedora.repo", "[fedora]\nenabled=1\n[fedora-debuginfo]\nenabled=0\n"),
                           ("openh264.repo", "[fedora-cisco-openh264]\nenabled=1\n"),
                           ("dmzd.repo", "[dmzd-testing]\nbaseurl=https://registry.example/x\n")):   # no enabled= means enabled
            with open(os.path.join(repos, name), "w") as f:
                f.write(text)
        ovr = os.path.join(self.dir, "ovr")
        run = lambda *a: subprocess.run(["bash", DNF, "--server", "http://cache1:3142", "--no-test", *a], capture_output=True, text=True,
                                        timeout=60, env=dict(os.environ, DNF_OVERRIDE_DIR=ovr, DNF_REPOS_DIR=repos))
        self.assertEqual(run("--cache-only", "--keep", "dmzd-testing").returncode, 0)
        text = open(os.path.join(ovr, "90-pkgcache.repo")).read()
        self.assertIn("[fedora-cisco-openh264]\nenabled=0", text)
        self.assertNotIn("dmzd-testing", text)
        self.assertNotIn("debuginfo", text)                 # already disabled: not ours to list
        self.assertIn("already as wanted", run("--cache-only", "--keep", "dmzd-testing").stdout)
        run()                                               # without --cache-only: the other repositories are enabled again
        self.assertNotIn("enabled=0", open(os.path.join(ovr, "90-pkgcache.repo")).read())

    def test_no_fallback_and_remove(self):
        self.run_dnf("--server", "http://cache1:3142", "--fallback", "none", "--no-test")
        text = open(os.path.join(self.dir, "90-pkgcache.repo")).read()
        self.assertNotIn("dl.fedoraproject.org", text)
        self.assertIn("already as wanted", self.run_dnf("--server", "http://cache1:3142", "--fallback", "none", "--no-test").stdout)
        self.assertEqual(self.run_dnf("--remove").returncode, 0)
        self.assertEqual(os.listdir(self.dir), [])


if __name__ == "__main__":
    unittest.main()
