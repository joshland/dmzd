// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
)

func TestClip_RFW5(t *testing.T) {
	long := strings.Repeat("a", 200)
	if got := fwClip(long); len(got) != 128 || !strings.HasSuffix(got, "...") {
		t.Errorf("len %d %q", len(got), got[120:])
	}
	// a multi-byte character cut in half is dropped, as the formula does
	s := strings.Repeat("a", 124) + "é" + strings.Repeat("b", 20)
	if got := fwClip(s); got != strings.Repeat("a", 124)+"..." {
		t.Errorf("got %q", got)
	}
	if fwClip("short") != "short" {
		t.Error("short comment changed")
	}
}

func TestStripCounter_RFW6(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`ip saddr @x counter drop`, `ip saddr @x drop`},
		{`counter jump drop_log comment "a counter b"`, `jump drop_log comment "a counter b"`},
		{`ip daddr @src_counter accept`, `ip daddr @src_counter accept`},
		{`x counter name ha_leak drop`, `x name ha_leak drop`},
		{`x my-counter y`, `x my-counter y`},
	} {
		if got := stripCounter(c.in); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIdent_RVPN15(t *testing.T) {
	if got := fwIdent("pol", "wg-0.a", "", "p"); got != "pol_wg_0_a__p" {
		t.Errorf("got %q", got)
	}
}

// TestDifferential_FirewallPyref renders the examples and mutated copies with dmzd and with the formula and requires the same
// hold and firewall files, services, packages and owned globs (R-FW-*, R-SEC-*). The default run samples the mutations;
// DMZ_DIFF_FULL=1 compares all of them.
func TestDifferential_FirewallPyref(t *testing.T) {
	var cases []testutil.Case
	files, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	rig, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	var mut []testutil.Case
	for _, f := range append(files, rig...) {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		cases = append(cases, testutil.Case{Name: base, Doc: root})
		mut = append(mut, testutil.Mutations(root, base)...)
		cases = append(cases, variants(root, base)...)
	}
	step := 1
	if os.Getenv("DMZ_DIFF_FULL") == "" {
		if step = len(mut)/250 + 1; step < 1 {
			step = 1
		}
	}
	for i := 0; i < len(mut); i += step {
		cases = append(cases, mut[i])
	}
	// keep the configs dmzd resolves: the formula's validator raises on some malformed ones (wan.dns: 12345), which would end the oracle run
	var valid []testutil.Case
	for _, c := range cases {
		if _, err := model.Resolve(c.Doc); err == nil {
			valid = append(valid, c)
		}
	}
	rc, py := testutil.PyRenderAll(t, valid)
	owned := []string{paths.NftHold, fwHoldUnit, paths.NftFile, paths.NftConf}
	compared, bad := 0, 0
	for _, c := range rc {
		want := py[c.File]
		if want.Invalid || want.Crash != "" {
			continue
		}
		doc, err := config.Load(c.File)
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(doc)
		if err != nil {
			continue
		}
		p := &plan.Plan{}
		renderFirewall(m, p)
		compared++
		for _, path := range owned[:4] {
			f := p.File(path)
			if f == nil {
				continue
			}
			if got, w := f.Content, want.Snapshot[plan.FileName(path)]; got != w {
				t.Errorf("%s: %s differs: %s", c.Name, path, diffLine(w, got))
				bad++
			}
		}
		var pj struct {
			Packages   []string `json:"packages"`
			OwnedGlobs []string `json:"owned_globs"`
			Services   []struct {
				Name, Component string
				Enabled         bool
				State           *string
			}
		}
		if err := json.Unmarshal([]byte(want.Snapshot["plan.json"]), &pj); err != nil {
			t.Fatal(err)
		}
		in := func(l []string, s string) bool {
			for _, x := range l {
				if x == s {
					return true
				}
			}
			return false
		}
		for _, g := range p.OwnedGlobs {
			if !in(pj.OwnedGlobs, g) {
				t.Errorf("%s: owned glob %s not in formula", c.Name, g)
			}
		}
		for _, g := range pj.OwnedGlobs {
			if strings.Contains(g, "nftables") && !in(p.OwnedGlobs, g) {
				t.Errorf("%s: formula owns %s", c.Name, g)
			}
		}
		if !in(pj.Packages, "nftables") {
			t.Errorf("%s: formula lacks package nftables", c.Name)
		}
		n := 0
		for _, s := range pj.Services {
			if s.Name != "nftables.service" {
				continue
			}
			if n >= len(p.Services) || p.Services[n].Name != s.Name || p.Services[n].Component != s.Component ||
				p.Services[n].Enabled != s.Enabled || (p.Services[n].State == nil) != (s.State == nil) {
				t.Errorf("%s: service %+v differs from %+v", c.Name, s, p.Services)
			}
			n++
		}
		if n != len(p.Services) {
			t.Errorf("%s: %d nftables services, formula %d", c.Name, len(p.Services), n)
		}
		if bad > 5 {
			t.Fatal("too many differences")
		}
	}
	t.Logf("compared %d configs of %d", compared, len(rc))
	if compared < 15 {
		t.Fatalf("only %d comparable configs", compared)
	}
}

func diffLine(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return "want " + a + " got " + b
		}
	}
	return ""
}

// variants switch on the options the goldens leave out: rule counters off, flowtable, each hold_ssh, zone policy.
func variants(root any, base string) []testutil.Case {
	var out []testutil.Case
	set := func(name string, kv ...any) {
		doc := testutil.Clone(root)
		m, ok := doc.(*config.Map)
		if !ok {
			return
		}
		for i := 0; i+2 < len(kv)+1; i += 3 {
			sec, _ := m.Get(kv[i].(string))
			sm, ok := sec.(*config.Map)
			if !ok {
				sm = config.NewMap()
				m.Set(kv[i].(string), sm)
			}
			sm.Set(kv[i+1].(string), kv[i+2])
		}
		out = append(out, testutil.Case{Name: base + "/variant/" + name, Doc: doc})
	}
	set("counters-off", "performance", "rule_counters", false)
	set("flowtable", "performance", "flowtable", true)
	set("hold-all", "firewall", "hold_ssh", "all")
	set("hold-none", "firewall", "hold_ssh", "none")
	set("hold-lan", "firewall", "hold_ssh", "lan")
	set("between-allow", "firewall", "between_zones", "allow")
	set("no-lan-to-wan", "firewall", "lan_to_wan", false)
	set("wan-ssh", "firewall", "wan_to_local", []any{"ssh", "icmp"})
	return out
}

// Q-HA-9: the renderer's copy of the link-local heartbeat port must equal ll.DefaultPort, or the firewall opens a port the heartbeat does not use.
func TestLLHeartbeatPort_QHA9_EqualsLibraryDefault(t *testing.T) {
	if llHeartbeatPort != ll.DefaultPort {
		t.Fatalf("render llHeartbeatPort %d != ll.DefaultPort %d", llHeartbeatPort, ll.DefaultPort)
	}
}
