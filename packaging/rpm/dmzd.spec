# dmzd: firewall and router configuration daemon and tools. Build from a checkout (packaging/docker/Dockerfile.fedora):
#   python3 packaging/gen-metadata.py fedora --rpm-dir $DIR
#   rpmbuild -bb --build-in-place --define "dmz_version $V" --define "dmz_inc $DIR" packaging/rpm/dmzd.spec
# The Requires lines come from packaging/deps.tsv through gen-metadata.py. No BuildRequires on golang: go.mod needs a newer Go than the
# distributions ship; the build container installs the official toolchain.
# dmzctl and dmz-mcp are in the dmzd-tools subpackage (Q-PKG-4, option A); dmzd requires it.
%bcond_without hook
# the SELinux module of dmzd (R-SEC-49, Q-FED-8): the dmzd-selinux subpackage; `rpmbuild --without selinux` on a builder without selinux-policy-devel
%bcond_without selinux
%global debug_package %{nil}
%global _missing_build_ids_terminate_build 0
# CentOS: the macro lives in systemd-rpm-macros, which the build image lacks
%{!?_tmpfilesdir:%global _tmpfilesdir %{_prefix}/lib/tmpfiles.d}
# same for the unit directory (the Arch package installs under /usr/lib/systemd/system)
%{!?_unitdir:%global _unitdir %{_prefix}/lib/systemd/system}
%{!?dmz_version:%global dmz_version %(grep '^var Version' internal/version/version.go | cut -d'"' -f2)}
%{!?dmz_inc:%global dmz_inc %{_builddir}/dmzd-inc}
# a release is 1; a testing build passes --define "dmz_rel 0.<run>" --define "dist %{nil}", the release of the dmzd-tools rpm of the same run (testing.yml)
%{!?dmz_rel:%global dmz_rel 1}

Name:           dmzd
Version:        %{dmz_version}
Release:        %{dmz_rel}%{?dist}
Summary:        Firewall and router configuration daemon
License:        GPL-2.0-only
URL:            https://git.ashbyte.com/Firewallers/dmzd
Requires:       %{name}-tools = %{version}-%{release}
%include %{dmz_inc}/requires-core.inc
%if %{with selinux}
# a box with SELinux policy gets dmzd's domain with dmzd; one without it is not asked to install a policy
Recommends:     (%{name}-selinux if selinux-policy-targeted)
%endif

%description
dmzd renders and applies a firewall/router configuration. The package holds dmzd, dmz-client, dmz-setup, dmz-vpn, dmz-ha-guard and
dmzd-witness. dmzctl and dmz-mcp are in dmzd-tools, which this package requires.

%package tools
Summary:        dmzctl and dmz-mcp: the client side of dmzd, without the daemon
Requires:       openssh-clients

%description tools
dmzctl (the CLI, also used on the box) and dmz-mcp (the MCP server), the dmzd-gateway skill under /usr/share/dmzd-tools/skills and the
docs. No service and no root-only files: for the operator's workstation.

%package webbs
Summary:        dmzd web bootstrap: a browser form on the box for the first gateway.yml (optional)
Suggests:       sudo

%description webbs
dmzd-webbs, a separate program (Q-API-2): a browser form on the box for the first gateway.yml. Optional: a box without it has no web bootstrap
and no listener for one. The install step of dmzd-webbs runs as root through sudo.

%package features
Summary:        dmzd with every feature dependency
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
%include %{dmz_inc}/requires-features.inc

%description features
Meta package: DHCP, DNS, high availability, single-IP HA, routing and VPN tools for a box that may run any mode of dmzd.

%package diag
Summary:        dmzd diagnostics: every tool a diagnosis of the box may want
BuildArch:      noarch
Requires:       %{name}-tools = %{version}-%{release}
%include %{dmz_inc}/requires-diag.inc

%description diag
Meta package (R-CLI-100): capture, path and latency, DNS, hardware, load and process tools, so dmzctl diag collects everything and a
remote session has what it needs. No files; nothing runs.

%if %{with selinux}
%package selinux
Summary:        SELinux policy module for dmzd: the confined domain dmzd_t
BuildArch:      noarch
BuildRequires:  selinux-policy-devel
Requires:       selinux-policy-targeted
Requires(post): selinux-policy-targeted policycoreutils
%{?selinux_requires}

%description selinux
The SELinux policy module dmzd (R-SEC-49): systemd starts /usr/bin/dmzd in the confined domain dmzd_t, with types of its own for /etc/dmz,
/var/lib/dmz, /run/dmz and /var/log/dmz. dmzctl and the programs dmzd drives keep their own domains. Built from packaging/selinux.
%endif

%prep
# built in place (rpmbuild --build-in-place): the repository is the build directory

%build
export CGO_ENABLED=0 GOFLAGS='-trimpath -mod=readonly'
mkdir -p %{_builddir}/dmzd-bin
# the browser migrator of dmzd-webbs (R-WEB-16) is embedded by internal/webbs and not in git: built before dmzd-webbs; a failure fails the build (as on Arch)
make webbs-wasm
for p in dmzd dmzctl dmz-client dmz-setup dmz-vpn dmz-ha-guard dmzd-witness dmz-mcp dmzd-webbs; do
  [ -d cmd/$p ] || continue
  go build -ldflags "-X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=%{version}" -o %{_builddir}/dmzd-bin/$p ./cmd/$p
done

%if %{with selinux}
make -C packaging/selinux -f %{_datadir}/selinux/devel/Makefile dmzd.pp
bzip2 -9 -k -f packaging/selinux/dmzd.pp
%endif

# The Kea hook (Zig, R-DNSN-13): Kea's run_script starts /usr/share/kea/scripts/kea-leaselink directly, so the package ships it and a build without zig fails.
# `rpmbuild --without hook` builds the exception package for a platform without Zig (docs/dev/DEPS.md): no hook, and doctor says AL-DNSN-1 on a node with lease names.
%if %{with hook}
command -v zig >/dev/null 2>&1 || { echo "zig not found: the Kea hook cannot be built (rpmbuild --without hook, docs/dev/DEPS.md)" >&2; exit 1; }
(cd hook/kea-leaselink && zig build -Doptimize=ReleaseSafe --prefix %{_builddir}/dmzd-hookout)
%endif

%install
install -d %{buildroot}%{_bindir} %{buildroot}/etc/dmz %{buildroot}/usr/lib/dmz/ha %{buildroot}/var/lib/dmz
install -d -m750 %{buildroot}/etc/dmz/ha
install -d -m700 %{buildroot}/etc/dmz/he %{buildroot}/etc/dmz/peer %{buildroot}/etc/dmz/ospf %{buildroot}/etc/dmz/ddns %{buildroot}/etc/dmz/ipsec
for b in dmzd dmz-client dmz-setup dmz-vpn dmz-ha-guard dmzd-witness; do
  install -m755 %{_builddir}/dmzd-bin/$b %{buildroot}%{_bindir}/
done
%if %{with selinux}
install -Dm644 packaging/selinux/dmzd.pp.bz2 %{buildroot}%{_datadir}/selinux/packages/targeted/dmzd.pp.bz2
install -Dm644 packaging/selinux/dmzd.if %{buildroot}%{_datadir}/selinux/devel/include/distributed/dmzd.if
%endif
%if %{with hook}
install -Dm755 %{_builddir}/dmzd-hookout/bin/kea-leaselink %{buildroot}/usr/share/kea/scripts/kea-leaselink
%endif
install -Dm644 packaging/arch/dmzd.tmpfiles %{buildroot}%{_tmpfilesdir}/dmzd.conf
# the same unit files as the Arch package; installed, not enabled (docs/install/INSTALL.md: systemctl enable --now dmzd; dmz-client-watch@<tunnel> on a road-warrior machine, Q-HA-7)
install -Dm644 packaging/arch/dmzd.service %{buildroot}%{_unitdir}/dmzd.service
install -Dm644 packaging/arch/dmzd-witness.service %{buildroot}%{_unitdir}/dmzd-witness.service
install -Dm644 packaging/arch/dmz-client-watch@.service %{buildroot}%{_unitdir}/dmz-client-watch@.service
# Prometheus rules, Alertmanager config and the Grafana dashboard (docs/admin/OBSERVABILITY.md): examples to copy, not enabled by anything
install -d %{buildroot}%{_datadir}/dmzd
cp -r contrib/observability %{buildroot}%{_datadir}/dmzd/
find %{buildroot}%{_datadir}/dmzd -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
# dmzd-tools: no service, no root-only files
install -d %{buildroot}%{_datadir}/dmzd-tools/skills
install -m755 %{_builddir}/dmzd-bin/dmzctl %{_builddir}/dmzd-bin/dmz-mcp %{buildroot}%{_bindir}/
cp -a skills/dmzd-gateway %{buildroot}%{_datadir}/dmzd-tools/skills/
# dmzd-webbs: its own package (R-WEB-27)
install -m755 %{_builddir}/dmzd-bin/dmzd-webbs %{buildroot}%{_bindir}/
# shell completion (R-CLI-69): generated by the built programs (dmz-setup has no subcommands: --completion bash)
cdir=%{buildroot}%{_datadir}/bash-completion/completions
install -d $cdir
for b in dmzd dmz-client dmz-vpn dmz-ha-guard dmzd-witness dmzctl dmz-mcp dmzd-webbs; do
  %{_builddir}/dmzd-bin/$b completion bash > $cdir/$b
done
%{_builddir}/dmzd-bin/dmz-setup --completion bash > $cdir/dmz-setup
chmod 644 $cdir/*

%files
%license LICENSE
%doc README.md docs/install/INSTALL.md docs/admin/OBSERVABILITY.md
%{_bindir}/dmzd
%{_bindir}/dmz-client
%{_bindir}/dmz-setup
%{_bindir}/dmz-vpn
%{_bindir}/dmz-ha-guard
%{_bindir}/dmzd-witness
%{_datadir}/bash-completion/completions/dmzd
%{_datadir}/bash-completion/completions/dmz-client
%{_datadir}/bash-completion/completions/dmz-setup
%{_datadir}/bash-completion/completions/dmz-vpn
%{_datadir}/bash-completion/completions/dmz-ha-guard
%{_datadir}/bash-completion/completions/dmzd-witness
%if %{with hook}
%attr(0755,root,root) /usr/share/kea/scripts/kea-leaselink
%endif
%dir /etc/dmz
%dir %attr(0750,root,systemd-network) /etc/dmz/ha
%dir %attr(0700,root,root) /etc/dmz/he
%dir %attr(0700,root,root) /etc/dmz/peer
%dir %attr(0700,root,root) /etc/dmz/ospf
%dir %attr(0700,root,root) /etc/dmz/ddns
%dir %attr(0700,root,root) /etc/dmz/ipsec
%dir /usr/lib/dmz
%dir /usr/lib/dmz/ha
%dir /var/lib/dmz
%{_tmpfilesdir}/dmzd.conf
%{_unitdir}/dmzd.service
%{_unitdir}/dmzd-witness.service
%{_unitdir}/dmz-client-watch@.service
%dir %{_datadir}/dmzd
%{_datadir}/dmzd/observability

%pre
# R-CLI-55: the restore point of an upgrade ($1 >= 2), taken by the installed dmzctl before the files are replaced, as the Arch pre_upgrade does.
# A failure never fails the transaction.
if [ "$1" -ge 2 ] && [ -x /usr/bin/dmzctl ]; then
  /usr/bin/dmzctl backup create --reason upgrade >/dev/null 2>&1 || echo "dmzd: could not take the upgrade restore point (dmzctl backup create)" >&2
fi
:

%post
# the new units become known to systemd and /run/dmz exists now (tmpfiles); nothing is enabled or started (a build image or chroot has no running systemd)
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  systemd-tmpfiles --create %{_tmpfilesdir}/dmzd.conf >/dev/null 2>&1 || :
fi
# R-SEC-41 (Q-SEC-3): install and upgrade move the old flat secret files into the per-kind directories and rewrite gateway.yml (idempotent; dmzctl is in dmzd-tools)
if [ -x /usr/bin/dmzctl ]; then
  /usr/bin/dmzctl secret migrate || echo "dmzd: dmzctl secret migrate left something for you (see above); dmzctl doctor lists it" >&2
fi
if [ "$1" -ge 2 ]; then
  # R-MIG-28 (Q-CFG-19): an upgrade brings the configuration to the schema of the new version (the automatic steps only; the configuration stays the same, the old files are kept); a manual step is named, never fatal
  if [ -x /usr/bin/dmzctl ]; then /usr/bin/dmzctl migrate upgrade --auto || :; fi
  # an upgrade restarts a running daemon on the new binary, as the Arch post_upgrade does
  if [ -d /run/systemd/system ]; then systemctl try-restart dmzd.service >/dev/null 2>&1 || :; fi
else
  cat <<'MSG'
dmzd is installed. To let it manage this box's interfaces:

  dmzctl host check                what stands in the way (NetworkManager, ...)
  dmzctl host adopt --write        a draft /etc/dmz/node.yml and dmzd.yml from the current network; review them
  dmzctl host takeover             stop NetworkManager, start systemd-networkd, apply the config (rolls back by itself)
  dmzctl host confirm              keep it
  systemctl enable --now dmzd      the management API on /run/dmz/dmzd.sock

docs: /usr/share/doc/dmzd/INSTALL.md
MSG
fi
:

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi

%files tools
%license LICENSE
%doc README.md docs/admin/MCP.md
%{_bindir}/dmzctl
%{_bindir}/dmz-mcp
%{_datadir}/bash-completion/completions/dmzctl
%{_datadir}/bash-completion/completions/dmz-mcp
%{_datadir}/dmzd-tools

%post tools
cat <<'MSG'
dmzd-tools is installed: dmzctl and dmz-mcp for this box or the operator's workstation. Nothing runs here; no service is enabled.

  dmzctl --help                        the CLI (the daemon is dmzd, a separate package)
  ln -s /usr/share/dmzd-tools/skills/dmzd-gateway ~/.claude/skills/
                                       the Claude Code skill, for your user (run it yourself; nothing touches your home directory)
MSG

%files webbs
%license LICENSE
%{_bindir}/dmzd-webbs
%{_datadir}/bash-completion/completions/dmzd-webbs

%files features

%files diag

%if %{with selinux}
# Fedora's SELinux packaging: the module is installed at priority 200 and the files whose context it changes are relabelled after the transaction
%pre selinux
%selinux_relabel_pre -s targeted

%post selinux
%selinux_modules_install -s targeted %{_datadir}/selinux/packages/targeted/dmzd.pp.bz2

%postun selinux
if [ $1 -eq 0 ]; then
  %selinux_modules_uninstall -s targeted dmzd
fi

%posttrans selinux
%selinux_relabel_post -s targeted

%files selinux
%license LICENSE
%{_datadir}/selinux/packages/targeted/dmzd.pp.bz2
%{_datadir}/selinux/devel/include/distributed/dmzd.if
%endif

%changelog
* Tue Oct 27 2026 Joshua Schmidlkofer <joshua@ashbyte.com> - %{version}-1
- Package build of dmzd (see internal/version/version.go).
