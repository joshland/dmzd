// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sbinTools are the tools Debian keeps in /usr/sbin and the rendered files name by absolute path.
var sbinTools = regexp.MustCompile(`/usr/(s?)bin/(nft|ethtool|conntrackd|conntrack|dhcpcd|nologin)\b`)

func allExamples(t *testing.T) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	if err != nil || len(names) == 0 {
		t.Fatalf("examples: %v", err)
	}
	var out []string
	for _, n := range names {
		out = append(out, strings.TrimSuffix(filepath.Base(n), ".yml"))
	}
	return out
}

// R-APPLY-3 (Q-PKG-9): rendered as Debian, every file and validator names nft, ethtool, conntrack, conntrackd and dhcpcd in /usr/sbin (Debian
// keeps it apart from /usr/bin); rendered as Arch, none does (the goldens).
func TestRender_RAPPLY3_DebianSbinPaths(t *testing.T) {
	for _, ex := range allExamples(t) {
		for _, tc := range []struct {
			id      string
			wantDir string
		}{{"", ""}, {"debian", "s"}} {
			m := renderExampleModel(t, ex)
			m.Distro = tc.id
			p := Render(m)
			check := func(where, s string) {
				for _, g := range sbinTools.FindAllStringSubmatch(s, -1) {
					if g[1] != tc.wantDir {
						t.Errorf("%s as %q: %s names %s", ex, tc.id, where, g[0])
					}
				}
			}
			for _, f := range p.Files {
				check(f.Path, f.Content)
				check(f.Path+" (validator)", f.Validate)
			}
		}
	}
}

// R-APPLY-3, R-DHCP-3, R-TIME-3, R-SEC-50 (Q-PKG-9): the values where Debian 13 differs, in a shared-WAN pair that serves DHCP and time.
func TestRender_RAPPLY3_DebianFamily(t *testing.T) {
	m := renderExampleModel(t, "gateway-ha-shared-wan")
	m.Distro = "debian"
	p := Render(m)
	kea := p.File("/etc/kea/kea-dhcp4.conf")
	if kea == nil {
		t.Fatal("no kea-dhcp4.conf")
	}
	if !strings.Contains(kea.Content, `"control-socket": {`) || strings.Contains(kea.Content, "control-sockets") {
		t.Error("Kea 2.6 takes one control-socket map")
	}
	if kea.Group != "_kea" || kea.Validate != "runuser -u _kea -- kea-dhcp4 -t %s" {
		t.Errorf("kea group %q validator %q", kea.Group, kea.Validate)
	}
	if p.File("/etc/chrony.conf") != nil || p.File("/etc/chrony/chrony.conf") == nil {
		t.Error("chrony's file is /etc/chrony/chrony.conf on Debian")
	}
	if p.File("/etc/systemd/system/chrony.service.d/dmz-time.conf") == nil || p.File("/etc/systemd/system/chronyd.service.d/dmz-time.conf") != nil {
		t.Error("the time drop-in goes under the real unit, chrony.service")
	}
	svc := map[string]bool{}
	for _, s := range p.Services {
		svc[s.Name] = true
	}
	for _, want := range []string{"kea-dhcp4-server.service", "chrony.service"} {
		if !svc[want] {
			t.Errorf("no service %s", want)
		}
	}
	for _, not := range []string{"kea-dhcp4.service", "chronyd.service", "knot-resolver.service"} {
		if svc[not] {
			t.Errorf("service %s on Debian", not)
		}
	}
	for path, want := range map[string]string{
		"/etc/apparmor.d/local/usr.sbin.kea-dhcp4": "/usr/share/kea/scripts/kea-leaselink Ux,",
		"/etc/apparmor.d/local/usr.sbin.chronyd":   "/run/dmz/chrony-sources.d/{,*} r,",
	} {
		f := p.File(path)
		if f == nil || !strings.Contains(f.Content, want) || f.Notify[0] != "reload apparmor" {
			t.Errorf("%s: %+v", path, f)
		}
		if owned(p.AllOwned(), path) {
			t.Errorf("%s is owned: a missing local file stops the profile from loading", path)
		}
	}
	// Arch renders none of it (and the goldens prove the rest of Arch's output)
	m.Distro = ""
	a := Render(m)
	for _, path := range []string{"/etc/apparmor.d/local/usr.sbin.kea-dhcp4", "/etc/apparmor.d/local/usr.sbin.chronyd", "/etc/chrony/chrony.conf"} {
		if a.File(path) != nil {
			t.Errorf("Arch renders %s", path)
		}
	}
}

func owned(globs []string, path string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, path); ok {
			return true
		}
	}
	return false
}

// R-DHCP-3 (Q-PKG-9): every golden Kea file, rendered for Debian, differs from Arch's only in the control socket entry: that one change made all
// of them pass Kea 2.6.3's `kea-dhcp4 -t` on the bed (docs/dev/DEBIAN-PLAN.md section 2).
func TestRender_RDHCP3_DebianKeaOnlySocketDiffers(t *testing.T) {
	for _, ex := range allExamples(t) {
		m := renderExampleModel(t, ex)
		arch := Render(m).File("/etc/kea/kea-dhcp4.conf")
		if arch == nil {
			continue
		}
		m.Distro = "debian"
		deb := Render(m).File("/etc/kea/kea-dhcp4.conf")
		want := strings.Replace(arch.Content, "\"control-sockets\": [\n      {\n        \"socket-type\": \"unix\",\n        \"socket-name\": \"/run/kea/kea4-ctrl-socket\"\n      }\n    ],",
			"\"control-socket\": {\n      \"socket-type\": \"unix\",\n      \"socket-name\": \"/run/kea/kea4-ctrl-socket\"\n    },", 1)
		if want == arch.Content {
			t.Fatalf("%s: the Arch file has no control-sockets entry in the expected form", ex)
		}
		if deb.Content != want {
			t.Errorf("%s: the Debian Kea file differs from Arch's by more than the control socket", ex)
		}
	}
}
