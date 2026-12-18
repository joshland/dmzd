// SPDX-License-Identifier: GPL-2.0-only

package distro

import (
	"reflect"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-APPLY-3 (Q-FED-1, Q-PKG-9): the table recognises Arch, Fedora and Debian from /etc/os-release and nothing else.
func TestDetect_RAPPLY3_Table(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     *Family
	}{
		{"arch", "NAME=\"Arch Linux\"\nID=arch\n", Arch},
		{"arch quoted", "ID=\"arch\"\n", Arch},
		{"an Arch derivative", "ID=omarchy\nID_LIKE=arch\n", Arch},
		{"fedora 45", "NAME=\"Fedora Linux\"\nVERSION_ID=45\nID=fedora\n", Fedora},
		{"fedora quoted", "ID=\"fedora\"\n", Fedora},
		{"a Red Hat clone has other names and repositories", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n", nil},
		{"debian 13", "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nID=debian\n", Debian},
		{"ubuntu is not Debian (Q-PKG-9 1A)", "ID=ubuntu\nID_LIKE=debian\n", nil},
		{"empty", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Detect(tc.in); got != tc.want {
				t.Errorf("Detect(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// R-APPLY-3: the OSFamily value of the apply options finds its family, and an unknown one finds none.
func TestByOSFamily_RAPPLY3(t *testing.T) {
	for name, want := range map[string]*Family{"Archlinux": Arch, "Fedora": Fedora, "Debian": Debian, "Ubuntu": nil, "other": nil, "": nil} {
		if got := ByOSFamily(name); got != want {
			t.Errorf("ByOSFamily(%q) = %v, want %v", name, got, want)
		}
	}
}

// R-APPLY-43: the plan names packages the Arch way; Arch gets them unchanged, Fedora gets its own names and Kea's hooks package.
func TestNames_RAPPLY43(t *testing.T) {
	in := []string{"nftables", "iproute2", "python-yaml", "kea", "wireguard-tools", "conntrack-tools", "kea"}
	for _, tc := range []struct {
		f    *Family
		want []string
	}{
		{Arch, []string{"nftables", "iproute2", "python-yaml", "kea", "wireguard-tools", "conntrack-tools"}},
		{Fedora, []string{"nftables", "iproute", "python3-pyyaml", "kea", "kea-hooks", "wireguard-tools", "conntrack-tools"}},
		{Debian, []string{"nftables", "iproute2", "python3-yaml", "kea-dhcp4-server", "wireguard-tools", "conntrack", "conntrackd"}},
	} {
		if got := tc.f.Names(in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.f.ID, got, tc.want)
		}
	}
}

// R-APPLY-43: what each package manager prints for a missing package is read back as the package's name.
func TestParseMissing_RAPPLY43(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    *Family
		out  string
		want []string
	}{
		{"pacman -T lists the missing", Arch, "kea\nradvd\n", []string{"kea", "radvd"}},
		{"pacman -T nothing missing", Arch, "", nil},
		{"rpm -q mixes installed and missing", Fedora, "nftables-1.1.6-1.fc45.x86_64\npackage kea is not installed\npackage kea-hooks is not installed\n", []string{"kea", "kea-hooks"}},
		{"rpm -q all installed", Fedora, "nftables-1.1.6-1.fc45.x86_64\n", nil},
	} {
		if got := tc.f.PM.ParseMissing(tc.out); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// R-APPLY-43: the commands. Arch's are the ones the engine always ran.
func TestCommands_RAPPLY43(t *testing.T) {
	n := []string{"a", "b"}
	if got := Arch.PM.MissingArgv(n); !reflect.DeepEqual(got, []string{"pacman", "-T", "a", "b"}) {
		t.Errorf("arch query %v", got)
	}
	if got := Arch.PM.InstallArgv(n); !reflect.DeepEqual(got, []string{"pacman", "-S", "--needed", "--noconfirm", "a", "b"}) {
		t.Errorf("arch install %v", got)
	}
	if got := Fedora.PM.MissingArgv(n); !reflect.DeepEqual(got, []string{"rpm", "-q", "a", "b"}) {
		t.Errorf("fedora query %v", got)
	}
	if got := Fedora.PM.InstallArgv(n); !reflect.DeepEqual(got, []string{"dnf", "-y", "install", "a", "b"}) {
		t.Errorf("fedora install %v", got)
	}
}

// R-DHCP-3: Arch's control socket in the Kea file is the one the readers use; Fedora's Kea accepts only /var/run/kea (a link to /run).
func TestKeaSocket_RDHCP3(t *testing.T) {
	if Arch.KeaSocket() != paths.KeaSocket {
		t.Errorf("arch %q, want %q", Arch.KeaSocket(), paths.KeaSocket)
	}
	if Fedora.KeaSocket() != "/var/run/kea/kea4-ctrl-socket" {
		t.Errorf("fedora %q", Fedora.KeaSocket())
	}
	if Of("") != Arch || Of("fedora") != Fedora || Of("nonsense") != Arch {
		t.Error("Of: the default is Arch")
	}
}

// R-APPLY-3 (Q-PKG-9): the values where Debian 13 differs, each as found on the bed; Arch and Fedora keep the Arch defaults.
func TestFamilyValues_RAPPLY3_Debian(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"kea unit", Debian.Unit("kea-dhcp4.service"), "kea-dhcp4-server.service"},
		{"kea unit, bare", Debian.Unit("kea-dhcp4"), "kea-dhcp4-server"},
		{"chrony unit", Debian.Unit("chronyd.service"), "chrony.service"},
		{"other units", Debian.Unit("dnsdist.service"), "dnsdist.service"},
		{"nft", Debian.Sbin("nft"), "/usr/sbin/nft"},
		{"kea group", Debian.KeaGroupName(), "_kea"},
		{"kea check", Debian.KeaCheck(), "runuser -u _kea -- kea-dhcp4 -t %s"},
		{"chrony file", Debian.ChronyFile(), "/etc/chrony/chrony.conf"},
		{"bird main", Debian.BirdMainFile(), "/etc/bird/bird.conf"},
		{"kea socket", Debian.KeaSocket(), "/run/kea/kea4-ctrl-socket"},
		{"arch kea unit", Arch.Unit("kea-dhcp4.service"), "kea-dhcp4.service"},
		{"arch nft", Arch.Sbin("nft"), "/usr/bin/nft"},
		{"fedora nft", Fedora.Sbin("nft"), "/usr/bin/nft"},
		{"arch kea check", Arch.KeaCheck(), "kea-dhcp4 -t %s"},
		{"arch chrony", Arch.ChronyFile(), "/etc/chrony.conf"},
		{"fedora bird", Fedora.BirdMainFile(), "/etc/bird.conf"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if !Debian.DnsForwardOnly || !Debian.KeaOneControlSocket || !Debian.AppArmor || Arch.KeaOneControlSocket || Fedora.AppArmor {
		t.Error("flags")
	}
}
