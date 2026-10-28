# dmzd: firewall and router configuration daemon and tools. Build from a checkout (packaging/docker/Dockerfile.fedora):
#   python3 packaging/gen-metadata.py fedora --rpm-dir $DIR
#   rpmbuild -bb --build-in-place --define "dmz_version $V" --define "dmz_inc $DIR" packaging/rpm/dmzd.spec
# The Requires lines come from packaging/deps.tsv through gen-metadata.py. No BuildRequires on golang: go.mod needs a newer Go than the
# distributions ship; the build container installs the official toolchain.
%global debug_package %{nil}
%global _missing_build_ids_terminate_build 0
%{!?dmz_version:%global dmz_version %(grep '^var Version' internal/version/version.go | cut -d'"' -f2)}
%{!?dmz_inc:%global dmz_inc %{_builddir}/dmzd-inc}

Name:           dmzd
Version:        %{dmz_version}
Release:        1%{?dist}
Summary:        Firewall and router configuration daemon and tools
License:        GPL-2.0-only
URL:            https://git.ashbyte.com/Firewallers/dmzd
%include %{dmz_inc}/requires-core.inc

%description
dmzd renders and applies a firewall/router configuration. The package holds dmzd, dmzctl, dmz-client, dmz-setup, dmz-vpn, dmz-ha-guard
and dmz-witness.

%package features
Summary:        dmzd with every feature dependency
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
%include %{dmz_inc}/requires-features.inc

%description features
Meta package: DHCP, DNS, high availability, single-IP HA, routing and VPN tools for a box that may run any mode of dmzd.

%prep
# built in place (rpmbuild --build-in-place): the repository is the build directory

%build
export CGO_ENABLED=0 GOFLAGS='-trimpath -mod=readonly'
mkdir -p %{_builddir}/dmzd-bin
for p in dmzd dmzctl dmz-client dmz-setup dmz-vpn dmz-ha-guard dmz-witness; do
  [ -d cmd/$p ] || continue
  go build -ldflags "-X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=%{version}" -o %{_builddir}/dmzd-bin/$p ./cmd/$p
done

%install
install -d %{buildroot}%{_bindir} %{buildroot}/etc/dmz %{buildroot}/usr/lib/dmz/ha %{buildroot}/var/lib/dmz
install -m755 %{_builddir}/dmzd-bin/* %{buildroot}%{_bindir}/
install -Dm644 packaging/arch/dmzd.tmpfiles %{buildroot}%{_tmpfilesdir}/dmzd.conf

%files
%license LICENSE
%doc README.md
%{_bindir}/dmz*
%dir /etc/dmz
%dir /usr/lib/dmz
%dir /usr/lib/dmz/ha
%dir /var/lib/dmz
%{_tmpfilesdir}/dmzd.conf

%files features

%changelog
* Tue Oct 27 2026 Joshua Schmidlkofer <joshua@ashbyte.com> - %{version}-1
- Package build of dmzd (see internal/version/version.go).
