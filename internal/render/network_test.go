// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
)

// networkOwn says whether a golden file name belongs to the sysctl, network or tunnel6 renderer.
func networkOwn(name string) bool {
	return (strings.HasPrefix(name, "etc__systemd__network__") && !strings.HasPrefix(name, "etc__systemd__network__20-dmz-vh-")) || name == "etc__sysctl.d__90-dmz.conf" ||
		name == "etc__modules-load.d__dmz.conf" || name == "etc__systemd__system__dmz-nic-tune.service" ||
		name == "etc__dmz__he-update.json" || strings.HasPrefix(name, "etc__systemd__system__dmz-he-update.")
}

var networkGlobs = map[string]bool{
	"/etc/sysctl.d/90-dmz.conf": true, "/etc/modules-load.d/dmz.conf": true, "/etc/systemd/system/dmz-nic-tune.service": true,
	"/etc/systemd/network/*-dmz-*": true, "/etc/dmz/he-update.json": true,
	"/etc/systemd/system/dmz-he-update.service": true, "/etc/systemd/system/dmz-he-update.timer": true,
}

var networkPkgs = map[string]bool{"wireguard-tools": true, "conntrack-tools": true, "ethtool": true}

// networkSummary is the comparable part of a plan: network-component services, own packages and own owned globs.
func networkSummary(svc []string, pk, gl []string) string {
	var pp, gg []string
	for _, x := range pk {
		if networkPkgs[x] {
			pp = append(pp, x)
		}
	}
	for _, x := range gl {
		if networkGlobs[x] {
			gg = append(gg, x)
		}
	}
	sort.Strings(pp)
	sort.Strings(gg)
	return fmt.Sprintf("services=%v packages=%v globs=%v", svc, pp, gg)
}

func networkRenderGo(doc any) (p *plan.Plan, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	m, err := model.Resolve(doc)
	if err != nil {
		return nil, err
	}
	p = &plan.Plan{}
	renderSysctl(m, p)
	renderNetwork(m, p)
	renderTunnel6(m, p)
	return p, nil
}

// TestDifferential_NetworkPyrender renders the examples and valid mutations with dmzd and the formula (R-NET, R-V6, R-HA, R-SW-3)
// and requires identical files, services, packages and owned globs for sysctl, network and tunnel6.
func TestDifferential_NetworkPyrender(t *testing.T) {
	var cases []testutil.Case
	ex, _ := filepath.Glob("../../reference/examples/*.yml")
	rig, _ := filepath.Glob("../../reference/examples/rig/*.yml")
	for _, f := range append(ex, rig...) {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		cases = append(cases, testutil.Case{Name: base, Doc: root})
		cases = append(cases, testutil.Mutations(root, base)...)
	}
	if os.Getenv("DMZ_DIFF_FULL") == "" {
		var some []testutil.Case
		for i, c := range cases {
			if i%12 == 0 || !strings.Contains(c.Name, "/") {
				some = append(some, c)
			}
		}
		cases = some
	}
	// the formula's validator crashes on some invalid mutations: keep the configs dmzd accepts
	var valid []testutil.Case
	for _, c := range cases {
		if _, err := model.Resolve(c.Doc); err == nil {
			valid = append(valid, c)
		}
	}
	rc, res := testutil.PyRenderAll(t, valid)
	compared, bad := 0, 0
	for _, c := range rc {
		py := res[c.File]
		if py.Invalid || py.Crash != "" {
			continue
		}
		p, err := networkRenderGo(c.Doc)
		if err != nil {
			t.Errorf("%s: dmzd failed where the formula renders: %v", c.Name, err)
			bad++
			continue
		}
		compared++
		got := map[string]string{}
		for _, f := range p.Files {
			got[plan.FileName(f.Path)] = f.Content
		}
		var diffs []string
		for n, txt := range py.Snapshot {
			if !networkOwn(n) {
				continue
			}
			if g, ok := got[n]; !ok {
				diffs = append(diffs, "missing "+n)
			} else if g != txt {
				diffs = append(diffs, "differs "+n)
			}
		}
		for n := range got {
			if _, ok := py.Snapshot[n]; !ok {
				diffs = append(diffs, "extra "+n)
			}
		}
		var pj struct {
			Services []struct{ Name, Component string } `json:"services"`
			Packages []string                           `json:"packages"`
			Owned    []string                           `json:"owned_globs"`
		}
		if err := json.Unmarshal([]byte(py.Snapshot["plan.json"]), &pj); err != nil {
			t.Fatal(err)
		}
		var ps, gs []string
		for _, s := range pj.Services {
			if s.Component == "network" {
				ps = append(ps, s.Name)
			}
		}
		for _, s := range p.Services {
			if s.Component == "network" {
				gs = append(gs, s.Name)
			}
		}
		if a, b := networkSummary(ps, pj.Packages, pj.Owned), networkSummary(gs, p.Packages, p.OwnedGlobs); a != b {
			diffs = append(diffs, "plan: want "+a+" got "+b)
		}
		if len(diffs) > 0 {
			bad++
			if bad <= 10 {
				t.Errorf("%s: %s", c.Name, strings.Join(diffs, "; "))
			}
		}
	}
	t.Logf("%d configs compared, %d differ", compared, bad)
	if compared < 10 {
		t.Fatalf("only %d configs compared", compared)
	}
}
