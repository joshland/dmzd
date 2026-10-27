// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
)

var haFiles = map[string]bool{
	"/etc/keepalived/keepalived.conf":                      true,
	"/etc/systemd/system/keepalived.service.d/dmz-ha.conf": true,
	"/usr/lib/dmz/ha/notify.sh":                            true,
	"/usr/lib/dmz/ha/ipv6.sh":                              true,
	"/etc/conntrackd/conntrackd.conf":                      true,
	"/etc/systemd/system/conntrackd.service.d/dmz-ha.conf": true,
}

// TestDifferential_RHA renders the examples and mutations with dmzd and the formula and compares keepalived and conntrackd
// output (R-HA, R-SW): files, their modes/notify, services of both units, packages and owned globs.
func TestDifferential_RHA(t *testing.T) {
	var cases []testutil.Case
	files, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	rig, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	files = append(files, rig...)
	for i, f := range files {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		cases = append(cases, testutil.Case{Name: base, Doc: root})
		muts := testutil.Mutations(root, base)
		if os.Getenv("DMZ_DIFF_FULL") == "" && len(muts) > 12 {
			step := len(muts) / 12
			var s []testutil.Case
			for j := i % step; j < len(muts) && len(s) < 12; j += step {
				s = append(s, muts[j])
			}
			muts = s
		}
		cases = append(cases, muts...)
	}
	var valid []testutil.Case
	for _, c := range cases {
		if _, err := model.Resolve(c.Doc); err == nil {
			valid = append(valid, c)
		}
	}
	rc, res := testutil.PyRenderAll(t, valid)
	checked := 0
	for _, c := range rc {
		py := res[c.File]
		if py.Invalid || py.Crash != "" {
			continue
		}
		m, err := model.Resolve(c.Doc)
		if err != nil {
			t.Fatal(err)
		}
		p := &plan.Plan{}
		renderKeepalived(m, p)
		renderConntrackd(m, p)
		checked++
		got := p.Snapshot()
		for path := range haFiles {
			name := plan.FileName(path)
			g, gok := got[name]
			w, wok := py.Snapshot[name]
			if gok != wok || string(g) != w {
				t.Errorf("%s: %s differs (go present=%v, python present=%v)", c.Name, path, gok, wok)
			}
		}
		var meta struct {
			Files    map[string]map[string]any `json:"files"`
			Services []map[string]any          `json:"services"`
			Packages []string                  `json:"packages"`
			Owned    []string                  `json:"owned_globs"`
		}
		if err := json.Unmarshal([]byte(py.Snapshot["plan.json"]), &meta); err != nil {
			t.Fatal(err)
		}
		for _, f := range p.Files {
			pf := meta.Files[f.Path]
			if pf == nil {
				continue
			}
			g := fmt.Sprintf("%o %v %q", f.Mode, f.Notify, strings.TrimPrefix(f.Validate, ""))
			w := fmt.Sprintf("%s %v %q", strings.TrimPrefix(pf["mode"].(string), "0o"), anyStrs(pf["notify"]), pyStr(pf["validate"]))
			if g != w {
				t.Errorf("%s: %s meta go %s, python %s", c.Name, f.Path, g, w)
			}
		}
		for _, s := range p.Services {
			found := false
			for _, ps := range meta.Services {
				if ps["name"] == s.Name {
					found = true
					st := ""
					if s.State != nil {
						st = *s.State
					}
					if ps["component"] != s.Component || ps["enabled"] != s.Enabled || fmt.Sprint(ps["state"]) != st {
						t.Errorf("%s: service %s differs: %v vs %+v", c.Name, s.Name, ps, s)
					}
				}
			}
			if !found {
				t.Errorf("%s: service %s not in python plan", c.Name, s.Name)
			}
		}
		for _, pk := range p.Packages {
			ok := false
			for _, x := range meta.Packages {
				ok = ok || x == pk
			}
			if !ok {
				t.Errorf("%s: package %s not in python plan", c.Name, pk)
			}
		}
		for _, o := range p.OwnedGlobs {
			ok := false
			for _, x := range meta.Owned {
				ok = ok || x == o
			}
			if !ok {
				t.Errorf("%s: owned glob %s not in python plan", c.Name, o)
			}
		}
	}
	t.Logf("compared %d of %d configs", checked, len(cases))
	if checked < 20 {
		t.Fatalf("only %d comparable configs", checked)
	}
}

func anyStrs(v any) []string {
	out := []string{}
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func pyStr(v any) string {
	if v == nil {
		return ""
	}
	return v.(string)
}
