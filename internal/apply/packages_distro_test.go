// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestPackages_RAPPLY3_RAPPLY43_Families: the family of the host decides the package manager and the names (Q-FED-1). The plan names packages the Arch
// way; Arch runs the commands it always ran, Fedora asks rpm and installs with dnf under its own names (iproute, python3-pyyaml, kea with kea-hooks).
func TestPackages_RAPPLY3_RAPPLY43_Families(t *testing.T) {
	for _, tc := range []struct {
		name, family string
		check        bool
		answer       Result
		query        string
		install      string // "" none
		reported     string
	}{
		{"arch installs what pacman -T reports", "Archlinux", false, Result{Stdout: "kea\n", Code: 127},
			"pacman -T nftables iproute2 python-yaml kea", "pacman -S --needed --noconfirm kea", "installed packages: kea"},
		{"arch check mode", "Archlinux", true, Result{Stdout: "kea\n", Code: 127},
			"pacman -T nftables iproute2 python-yaml kea", "", "would install: kea"},
		{"fedora installs what rpm -q reports, by Fedora names", "Fedora", false,
			Result{Stdout: "nftables-1.1.6-1.fc45.x86_64\npackage python3-pyyaml is not installed\npackage kea-hooks is not installed\n", Code: 2}, // rpm -q exits with the number of names it did not find
			"rpm -q nftables iproute python3-pyyaml kea kea-hooks", "dnf -y install python3-pyyaml kea-hooks", "installed packages: python3-pyyaml kea-hooks"},
		{"fedora check mode", "Fedora", true, Result{Stdout: "package kea-hooks is not installed\n", Code: 1},
			"rpm -q nftables iproute python3-pyyaml kea kea-hooks", "", "would install: kea-hooks"},
		{"fedora nothing missing", "Fedora", false, Result{Stdout: "all-installed-1.0\n"},
			"rpm -q nftables iproute python3-pyyaml kea kea-hooks", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{Packages: []string{"kea", "nftables"}}
			e, _, run := newEnv(t, p, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = tc.family; o.Check = tc.check })
			run.On(`^(pacman -T|rpm -q) `, tc.answer)
			rep, err := e.Apply(context.Background())
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			f := strings.Fields(tc.query)
			if got := run.Ran(f[0] + " " + f[1]); len(got) != 1 || got[0] != tc.query {
				t.Errorf("query: %v, want %s", got, tc.query)
			}
			installs := append(run.Ran("pacman -S"), run.Ran("dnf ")...)
			switch {
			case tc.install == "" && len(installs) != 0:
				t.Errorf("nothing may be installed: %v", installs)
			case tc.install != "" && (len(installs) != 1 || installs[0] != tc.install):
				t.Errorf("install: %v, want %s", installs, tc.install)
			}
			if !strings.Contains(strings.Join(rep.Changes, "\n"), tc.reported) {
				t.Errorf("changes %v lack %q", rep.Changes, tc.reported)
			}
		})
	}
}

// TestPackages_RAPPLY43_QueryFailure: a query that fails (not the "missing" exit code) stops the apply under the command's own name.
func TestPackages_RAPPLY43_QueryFailure(t *testing.T) {
	for family, want := range map[string]string{"Archlinux": "pacman -T failed", "Fedora": "rpm -q failed"} {
		e, _, run := newEnv(t, &plan.Plan{}, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = family })
		run.On(`^(pacman -T|rpm -q) `, Result{Code: 2, Stderr: "boom"})
		if _, err := e.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", family, err, want)
		}
	}
}

// TestPlatform_RAPPLY3_FedoraPasses: the platform gate takes Fedora and Debian (Q-PKG-9) and still refuses another family.
func TestPlatform_RAPPLY3_FedoraPasses(t *testing.T) {
	for family, refused := range map[string]bool{"Archlinux": false, "Fedora": false, "Debian": false, "Ubuntu": true, "other": true, "": true} {
		e, _, run := newEnv(t, &plan.Plan{}, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = family })
		run.On(`^(pacman -T|rpm -q|sh -c for p) `, Result{})
		_, err := e.Apply(context.Background())
		if got := err != nil && strings.Contains(err.Error(), "dmz supports Arch Linux, Fedora and Debian only"); got != refused {
			t.Errorf("%q: refused %v (%v), want %v", family, got, err, refused)
		}
	}
}

// TestPackages_RAPPLY64_DaemonInstallsNone: with NoInstall (the daemon, Q-FED-8) a missing package fails the apply before anything is written, naming the
// packages and the command that installs them; nothing is installed. InstallPackages (dmzctl apply, before it hands over) installs them.
func TestPackages_RAPPLY64_DaemonInstallsNone(t *testing.T) {
	p := &plan.Plan{Packages: []string{"kea"}}
	e, fsys, run := newEnv(t, p, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = "Fedora"; o.NoInstall = true })
	run.On(`^rpm -q `, Result{Stdout: "package kea-hooks is not installed\n", Code: 1})
	before := strings.Join(fsys.Paths(), "\n")
	_, err := e.Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "needs packages that are not installed: kea-hooks") || !strings.Contains(err.Error(), "dmzctl apply") ||
		!strings.Contains(err.Error(), "dnf -y install kea-hooks") {
		t.Fatalf("err = %v", err)
	}
	if got := run.Ran("dnf "); len(got) != 0 {
		t.Errorf("the daemon installed: %v", got)
	}
	if after := strings.Join(fsys.Paths(), "\n"); after != before {
		t.Errorf("files were written before the refusal:\n%s", after)
	}

	_, _, run2 := newEnv(t, p, Extras{}, nil)
	run2.On(`^rpm -q `, Result{Stdout: "package kea-hooks is not installed\n", Code: 1})
	opt := DefaultOptions()
	opt.OSFamily, opt.NoInstall = "Fedora", true
	got, err := InstallPackages(context.Background(), opt, run2, p, nil)
	if err != nil || len(got) != 1 || got[0] != "kea-hooks" {
		t.Fatalf("InstallPackages = %v, %v", got, err)
	}
	if i := run2.Ran("dnf "); len(i) != 1 || i[0] != "dnf -y install kea-hooks" {
		t.Errorf("install: %v", i)
	}
}

// TestPackages_RAPPLY43_Debian (Q-PKG-9): Debian asks dpkg which names are missing and installs them with apt-get through the script that keeps the
// new daemons from starting and disables what the install enabled; the plan's names become Debian's.
func TestPackages_RAPPLY43_Debian(t *testing.T) {
	p := &plan.Plan{Packages: []string{"kea", "bird"}}
	e, _, run := newEnv(t, p, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = "Debian" })
	run.On(`^sh -c for p`, Result{Stdout: "kea-dhcp4-server\nbird2\n"})
	_, _ = e.Apply(context.Background())
	q := run.Ran("sh -c for p")
	if len(q) != 1 || !strings.HasSuffix(q[0], " sh nftables iproute2 python3-yaml kea-dhcp4-server bird2") {
		t.Fatalf("query %v", q)
	}
	in := run.Ran("sh -c set -e")
	if len(in) != 1 || !strings.HasSuffix(in[0], " sh kea-dhcp4-server bird2") || !strings.Contains(in[0], "policy-rc.d") || !strings.Contains(in[0], "systemctl disable") {
		t.Fatalf("install %v", in)
	}
}

// R-APPLY-36, R-APPLY-3 (local KVM bed 2026-12-15): dnsdist runs as the family's group and reads the console key through it. Debian's group is
// _dnsdist; with the Arch name the key stayed root-only, dnsdist opened no console and the next reload was refused.
func TestConsoleKey_RAPPLY36_FamilyGroup(t *testing.T) {
	for _, tc := range []struct{ family, group string }{{"Archlinux", "dnsdist"}, {"Debian", "_dnsdist"}} {
		p := &plan.Plan{}
		p.AddFile("/etc/dmz/dns-overrides.lua", "x", plan.Component("dns"))
		fsys := NewMemFS()
		fsys.Groups[tc.group] = true
		fsys.Put("/etc/dmz/dns-console.key", "k", 0o600)
		e, _, _ := newEnvOn(t, fsys, p, Extras{DNSEnabled: true}, func(o *Options) { o.OSFamily = tc.family })
		apply(t, e)
		fi, err := fsys.Lstat("/etc/dmz/dns-console.key")
		if err != nil || fi.Group != tc.group || fi.Mode&0o777 != 0o640 {
			t.Errorf("%s: the key is %s %o, want root:%s 0640 (%v)", tc.family, fi.Group, fi.Mode&0o777, tc.group, err)
		}
	}
}
