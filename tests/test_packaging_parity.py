# SPDX-License-Identifier: GPL-2.0-only
"""report-23: the RPM spec and the Debian files hold the same packages, units and docs as the Arch PKGBUILD (the reference).

Parses packaging/arch/PKGBUILD, packaging/rpm/dmzd.spec, packaging/debian/{control.in,rules}; no distribution tool is needed.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "packaging"
PKGBUILD = (PKG / "arch/PKGBUILD").read_text()
SPEC = (PKG / "rpm/dmzd.spec").read_text()
RULES = (PKG / "debian/rules").read_text()
CONTROL = (PKG / "debian/control.in").read_text()

# dmzd-prometheus (R-API-15) is Arch only for now: the exporter's package and unit names differ on Debian and Fedora (Q-API-4 actions).
# dmzd-all (R-CLI-75, it needs dmzd-keyring), the Terraform provider and the dmzd-admin meta package (R-WEB-63) are for the administrator's workstation, packaged on Arch only
PACKAGES = {"dmzd", "dmzd-tools", "dmzd-features", "dmzd-webbs", "dmzd-diag"}   # dmzd-diag: R-CLI-100, on all three
UNITS = {"dmzd.service", "dmz-client-watch@.service", "dmzd-witness.service"}   # the witness unit: R-SW-29, installed and enabled by nobody
DOCS = {"README.md", "INSTALL.md", "OBSERVABILITY.md"}


def code(text):
    """The text without comment lines and without the bodies of heredoc messages (a comment or the guidance printed to the admin may name
    `systemctl enable`; neither runs it)."""
    text = re.sub(r"<<'(\w+)'\n.*?^\1$", "", text, flags=re.S | re.M)
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


def arch_func(name):
    m = re.search(r"^package_%s\(\) \{\n(.*?)^\}" % re.escape(name), PKGBUILD, re.S | re.M)
    assert m, "package_%s not in the PKGBUILD" % name
    return m.group(1)


def arch_packages():
    m = re.search(r"^pkgname=\((.*?)\)", PKGBUILD, re.M)
    return set(m.group(1).split()) - {"terraform-provider-dmz", "dmzd-admin", "dmzd-all", "dmzd-prometheus"}


def spec_section(name):
    """The text of %files <name> (name '' is the main package)."""
    hdr = r"^%files" + (r" " + re.escape(name) if name else "") + r"\n"
    m = re.search(hdr + r"(.*?)(?=^%(?:files|post|postun|package|changelog|description|install)\b|\Z)", SPEC, re.S | re.M)
    assert m, "%%files %s not in the spec" % name
    return m.group(1)


def spec_packages():
    return {"dmzd"} | {"dmzd-" + n for n in re.findall(r"^%package (\S+)", SPEC, re.M)}


def deb_packages():
    return set(re.findall(r"^Package: (\S+)", CONTROL, re.M))


def test_package_sets_match_arch():
    assert arch_packages() == PACKAGES
    # dmzd-selinux is the rpm family's only (R-SEC-49: SELinux is Fedora's and RHEL's framework; Arch ships none, the deb side gets AppArmor)
    assert spec_packages() == PACKAGES | {"dmzd-selinux"}
    assert deb_packages() == PACKAGES


def test_arch_installs_the_two_units_from_packaging_arch():
    body = arch_func("dmzd")
    got = set(re.findall(r"packaging/arch/(\S+\.service) ", body))
    assert got == UNITS


def test_rpm_installs_the_same_units_not_enabled():
    for u in UNITS:
        assert re.search(r"install -Dm644 packaging/arch/%s %%\{buildroot\}%%\{_unitdir\}/%s" % (re.escape(u), re.escape(u)), SPEC), u
        assert "%{_unitdir}/" + u in spec_section(""), u
    assert re.search(r"^%\{!\?_unitdir:%global _unitdir ", SPEC, re.M), "CentOS image: no systemd-rpm-macros, needs the fallback"
    # installed, not enabled (as Arch): no enable, no systemd_post preset macros
    assert not re.search(r"systemctl\s+(enable|start|--now)|%systemd_post|%systemd_preun|%post.*preset", code(SPEC))
    assert re.search(r"daemon-reload", SPEC)


def test_deb_installs_the_same_units_not_enabled():
    for u in UNITS:
        assert re.search(r"install -Dm644 packaging/arch/%s \$\(D\)/usr/lib/systemd/system/%s" % (re.escape(u), re.escape(u)), RULES), u
    # debhelper must not generate enable/start snippets for them
    assert re.search(r"^override_dh_installsystemd:\s*$", RULES, re.M)
    assert not re.search(r"systemctl\s+(enable|start)|dh_installsystemd\b.*--enable", code(RULES))
    post = (PKG / "debian/dmzd.postinst").read_text()
    assert "daemon-reload" in post
    assert not re.search(r"systemctl\s+(enable|start)|deb-systemd-helper", post)


def test_docs_match_arch():
    arch = set(re.findall(r"usr/share/doc/\$pkgname/(\S+?)\"", arch_func("dmzd")))
    assert arch == DOCS
    doc = re.search(r"^%doc (.*)$", spec_section(""), re.M).group(1).split()
    assert {Path(d).name for d in doc} == DOCS, doc
    for d in DOCS:
        assert re.search(r"install -Dm644 \S*%s \$\(D\)/usr/share/doc/dmzd/%s" % (re.escape(d), re.escape(d)), RULES), d


def test_observability_examples_shipped_everywhere():
    assert 'cp -r contrib/observability "$pkgdir/usr/share/$pkgname/"' in arch_func("dmzd")
    assert "contrib/observability" in SPEC and "%{_datadir}/dmzd/observability" in spec_section("")
    assert re.search(r"cp -r contrib/observability \$\(D\)/usr/share/dmzd/", RULES)


def test_webbs_package_everywhere():
    assert "usr/bin/dmzd-webbs" in arch_func("dmzd-webbs")
    assert "%{_bindir}/dmzd-webbs" in spec_section("webbs")
    assert re.search(r"debian/dmzd-webbs/usr/bin|\$\(W\)/usr/bin", RULES)
    # sudo is an optional dependency, as the PKGBUILD's optdepends
    assert "sudo" in arch_func("dmzd-webbs")
    sub = re.search(r"^%package webbs\n(.*?)(?=^%description)", SPEC, re.S | re.M).group(1)
    assert re.search(r"^(Suggests|Recommends):\s+sudo", sub, re.M)
    blk = re.search(r"^Package: dmzd-webbs\n(.*?)(?=^Package: |\Z)", CONTROL, re.S | re.M).group(1)
    assert re.search(r"^(Suggests|Recommends): sudo", blk, re.M)
    # dmzd must not own the binary too (two packages cannot own one file): not in the dmzd %files nor its install loop
    assert "dmzd-webbs" not in re.search(r"^for b in (.*?);", SPEC.split("%install")[1], re.M).group(1)
    assert "dmzd-webbs" not in re.search(r"for b in (.*?);", RULES).group(1)
    # the licence file, as on Arch
    assert "LICENSE" in arch_func("dmzd-webbs")
    assert "%license LICENSE" in spec_section("webbs")


def test_webbs_is_built_after_the_wasm_and_a_failure_fails_the_build():
    build_arch = PKGBUILD.index("make webbs-wasm")
    assert build_arch < PKGBUILD.index("dmzd-webbs; do")
    assert "dmzd-webbs" in re.search(r"for p in (.*?); do", SPEC, re.S).group(1)
    assert SPEC.index("make webbs-wasm") < SPEC.index("for p in dmzd ")
    assert "dmzd-webbs" in re.search(r"^CMDS := (.*)$", RULES, re.M).group(1)
    assert RULES.index("$(MAKE) webbs-wasm") < RULES.index("for p in $(CMDS)")
    # no `|| true` / `|| :` swallowing the failure
    assert not re.search(r"webbs-wasm[^\n]*\|\|\s*(true|:)", SPEC + RULES)


def test_RWEB63_dmzd_admin_is_a_daemonless_arch_meta_package():
    """R-WEB-63: dmzd-admin owns no file, depends on dmzd-tools (dmzctl) and dmzd-webbs, and pulls in no daemon, unit or nftables/kernel package."""
    f = arch_func("dmzd-admin")
    assert "dmzd-tools" in f and "dmzd-webbs" in f
    deps = re.search(r"^\s*depends=\((.*)\)", f, re.M).group(1)
    for banned in ("nftables", "systemd", "keepalived", "conntrack", "dmzd=", "wireguard"):
        assert banned not in deps
    assert "install -D" not in f and "systemctl" not in f
    assert "dmzd-admin" in PKGBUILD.split("pkgname=(")[1].split(")")[0]


def test_rpm_scriptlets_match_arch_install_RCLI55():
    """R-CLI-55, R-SEC-41: the rpm does what packaging/arch/dmzd.install does: the upgrade restore point before the files are replaced (%pre, upgrade
    only), the secret migration and a try-restart after an upgrade (%post), the first-install guidance once; and a testing build's release is settable
    (dmz_rel) so the daemon's Requires meets the dmzd-tools rpm of the same run (testing.yml fedora-testing)."""
    arch = (PKG / "arch/dmzd.install").read_text()
    assert "backup create --reason upgrade" in arch
    pre = re.search(r"^%pre\n(.*?)^%post\n", SPEC, re.M | re.S)
    assert pre and '"$1" -ge 2' in pre.group(1) and "dmzctl backup create --reason upgrade" in pre.group(1)
    post = re.search(r"^%post\n(.*?)^%postun\n", SPEC, re.M | re.S).group(1)
    assert "dmzctl secret migrate" in post and "try-restart dmzd.service" in post and "dmzctl host takeover" in post
    assert "Release:        %{dmz_rel}%{?dist}" in SPEC and "%{!?dmz_rel:%global dmz_rel 1}" in SPEC


def test_rpm_selinux_subpackage_ships_and_loads_the_module():
    """R-SEC-49: the module built from packaging/selinux at build time, installed where Fedora's SELinux packaging puts it, loaded and relabelled by
    the selinux-policy macros, removed only on the last uninstall; dmzd recommends it where the targeted policy is installed."""
    for want in (r"make -C packaging/selinux -f %\{_datadir\}/selinux/devel/Makefile dmzd\.pp",
                 r"%\{_datadir\}/selinux/packages/targeted/dmzd\.pp\.bz2",
                 r"%selinux_modules_install -s targeted %\{_datadir\}/selinux/packages/targeted/dmzd\.pp\.bz2",
                 r"if \[ \$1 -eq 0 \]; then\n  %selinux_modules_uninstall -s targeted dmzd",
                 r"%selinux_relabel_pre -s targeted", r"%selinux_relabel_post -s targeted",
                 r"BuildRequires:  selinux-policy-devel",
                 r"Recommends:     \(%\{name\}-selinux if selinux-policy-targeted\)"):
        assert re.search(want, SPEC), want
    for f in ("Dockerfile.fedora", "Dockerfile.centos"):
        assert "selinux-policy-devel" in (PKG / "docker" / f).read_text(), f
