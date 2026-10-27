// SPDX-License-Identifier: GPL-2.0-only

package render_test

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
)

// vpnOwned selects the files of the vpn, bird, radvd and sharedwan renderers.
func vpnOwned(path string) bool {
	switch {
	case strings.HasPrefix(path, "/etc/dmz/vpn/"), strings.HasPrefix(path, "/etc/systemd/network/20-dmz-vh-"),
		strings.HasPrefix(path, "/etc/bird/"), strings.HasPrefix(path, "/etc/systemd/system/bird.service.d/"),
		strings.HasPrefix(path, "/usr/lib/dmz/ha/wan"), strings.HasPrefix(path, "/usr/lib/dmz/ha/dhcpcd-hook"),
		strings.HasPrefix(path, "/usr/lib/dmz/ha/bird-gate"):
		return true
	}
	switch path {
	case "/etc/systemd/system/dmz-vpn@.service", "/etc/radvd.conf", "/etc/dmz/dhcpcd-wan.conf", "/etc/dmz/ha-guard.json",
		"/etc/systemd/system/dmz-ha-guard.service":
		return true
	}
	return false
}

func vpnService(n string) bool {
	return strings.HasPrefix(n, "dmz-vpn@") || n == "bird.service" || n == "radvd.service" || n == "dmz-ha-guard.service"
}

var vpnPackages = map[string]bool{"bird": true, "wireguard-tools": true, "radvd": true, "dhcpcd": true, "iputils": true}

var vpnGlobs = map[string]bool{"/etc/dmz/vpn/*.json": true, "/etc/dmz/vpn/*.nft": true, "/etc/systemd/network/*-dmz-vh-*.network": true,
	"/etc/bird/dmz-vpn.conf": true, "/etc/bird/dmz-example.conf": true, "/etc/systemd/system/bird.service.d/dmz-ha.conf": true,
	"/etc/radvd.conf": true, "/etc/dmz/dhcpcd-wan.conf": true, "/etc/dmz/ha-guard.json": true, "/etc/systemd/system/dmz-ha-guard.service": true}

// TestDifferential_VPNBirdRadvdSharedWan renders the examples and valid mutations with dmzd and with the formula and requires the same
// files, services, packages and owned globs for R-VPN, R-BIRD, R-V6 (radvd) and R-SW. Sampled; DMZ_DIFF_FULL=1 runs everything.
func TestDifferential_VPNBirdRadvdSharedWan(t *testing.T) {
	var cases []testutil.Case
	files, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	rig, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	files = append(files, rig...)
	if len(files) == 0 {
		t.Fatal("no examples")
	}
	for _, f := range files {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		cases = append(cases, testutil.Case{Name: base, Doc: root})
		mut := testutil.Mutations(root, base)
		if !testing.Short() && !fullDiff() {
			step := len(mut)/20 + 1
			var s []testutil.Case
			for i := 0; i < len(mut); i += step {
				s = append(s, mut[i])
			}
			mut = s
		}
		cases = append(cases, mut...)
	}
	var valid []testutil.Case
	for _, c := range cases {
		if _, err := model.Resolve(c.Doc); err == nil {
			valid = append(valid, c)
		}
	}
	rc, py := testutil.PyRenderAll(t, valid)
	compared, bad := 0, 0
	for i, c := range rc {
		want := py[c.File]
		if want.Invalid || want.Crash != "" {
			continue
		}
		m, err := model.Resolve(valid[i].Doc)
		if err != nil {
			t.Fatal(err)
		}
		p := render.Render(m)
		compared++
		report := func(f string, a ...any) {
			t.Errorf(c.Name+": "+f, a...)
			bad++
		}
		if bad > 10 {
			t.Fatal("too many differences")
		}
		got := map[string]string{}
		for _, f := range p.Files {
			if vpnOwned(f.Path) {
				got[plan.FileName(f.Path)] = f.Content
			}
		}
		for name, text := range want.Snapshot {
			if name == "plan.json" || !vpnOwned("/"+strings.ReplaceAll(name, "__", "/")) {
				continue
			}
			if g, ok := got[name]; !ok {
				report("missing %s", name)
			} else if g != text && !vpnNumericName.MatchString(text) {
				report("%s differs:\n got %q\nwant %q", name, g, text)
			}
			delete(got, name)
		}
		for name := range got {
			report("extra %s", name)
		}
		var pj struct {
			Services []struct{ Name, Component string }
			Packages []string
			Owned    []string `json:"owned_globs"`
			Files    map[string]struct {
				Mode, Component string
				Notify          []string
				Validate        any
			}
			VPN []string `json:"vpn_namespaces"`
		}
		if err := json.Unmarshal([]byte(want.Snapshot["plan.json"]), &pj); err != nil {
			t.Fatal(err)
		}
		var wsvc, gsvc []string
		for _, s := range pj.Services {
			if vpnService(s.Name) {
				wsvc = append(wsvc, s.Name)
			}
		}
		for _, s := range p.Services {
			if vpnService(s.Name) {
				gsvc = append(gsvc, s.Name)
			}
		}
		if strings.Join(wsvc, ",") != strings.Join(gsvc, ",") {
			report("services %v != %v", gsvc, wsvc)
		}
		for _, pk := range pj.Packages {
			// another renderer asks for wireguard-tools too (without namespaces)
			if vpnPackages[pk] && !has(p.Packages, pk) && (pk != "wireguard-tools" || len(m.Namespaces) > 0) {
				report("package %s missing", pk)
			}
		}
		for _, pk := range p.Packages {
			if vpnPackages[pk] && !has(pj.Packages, pk) {
				report("package %s extra", pk)
			}
		}
		for g := range vpnGlobs {
			if has(pj.Owned, g) != has(p.OwnedGlobs, g) {
				report("owned glob %s differs", g)
			}
		}
		if strings.Join(pj.VPN, ",") != strings.Join(sortedCopy(p.VPNNamespaces), ",") && len(pj.VPN) > 0 {
			report("vpn_namespaces %v != %v", p.VPNNamespaces, pj.VPN)
		}
	}
	t.Logf("%d configs compared of %d valid", compared, len(valid))
	if compared < 10 {
		t.Fatalf("only %d configs compared", compared)
	}
}

// vpnNumericName: a YAML peer name like 12345 is an int in the formula's model and prints as a JSON number; dmzd's model keeps it a
// string (reported as a divergence, the formula accepts such names by accident).
var vpnNumericName = regexp.MustCompile(`"name": \d`)

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func sortedCopy(l []string) []string {
	c := append([]string(nil), l...)
	for i := range c {
		for j := i + 1; j < len(c); j++ {
			if c[j] < c[i] {
				c[i], c[j] = c[j], c[i]
			}
		}
	}
	return c
}
