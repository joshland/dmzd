// SPDX-License-Identifier: GPL-2.0-only

package sysctl

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func i64(n int64) *int64 { return &n }

func TestValidate_QCFG4_Rules(t *testing.T) {
	known := func(n string) bool { return n == "ha0" }
	tests := []struct {
		name       string
		s          Section
		wantErr    []string // substrings, one per expected error in order
		wantAlerts []string // "severity:key"
	}{
		{"critical key refused names requirement", Section{Tuning: map[string]any{"net.ipv4.ip_forward": 0}}, []string{"R-NET-7"}, nil},
		{"critical bird key names R-BGP-7", Section{Tuning: map[string]any{"net.ipv4.conf.all.rp_filter": 2}}, []string{"R-BGP-7"}, nil},
		{"unknown key hints dangerous", Section{Tuning: map[string]any{"vm.swappiness": 1}}, []string{"sysctl.dangerous"}, nil},
		{"range error", Section{Tuning: map[string]any{"net.core.netdev_budget": 5}}, []string{"300-10000"}, nil},
		{"type error", Section{Tuning: map[string]any{"net.core.netdev_budget": "many"}}, []string{"must be an integer"}, nil},
		{"valid tuning", Section{Tuning: map[string]any{"net.core.netdev_budget": 900}}, nil, nil},
		{"unknown interface", Section{Interfaces: map[string]InterfaceSection{"eth9": {IPv6: &IPv6{}}}}, []string{"unknown interface"}, nil},
		{"addr_gen_mode range", Section{Interfaces: map[string]InterfaceSection{"ha0": {IPv6: &IPv6{AddrGenMode: i64(4)}}}}, []string{"0-3"}, nil},
		{"valid interface", Section{Interfaces: map[string]InterfaceSection{"ha0": {IPv6: &IPv6{AcceptRA: i64(0)}}}}, nil, nil},
		{"dangerous critical is critical alert", Section{Dangerous: map[string]any{"net.ipv4.conf.all.rp_filter": 2}}, nil, []string{"critical:net.ipv4.conf.all.rp_filter"}},
		{"dangerous other is warning", Section{Dangerous: map[string]any{"vm.swappiness": "x"}}, nil, []string{"warning:vm.swappiness"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Validate(tc.s, known)
			if len(r.Errors) != len(tc.wantErr) {
				t.Fatalf("errors = %+v", r.Errors)
			}
			for i, w := range tc.wantErr {
				if !strings.Contains(r.Errors[i].Message, w) {
					t.Errorf("error %d = %q, want %q", i, r.Errors[i].Message, w)
				}
			}
			if len(r.Alerts) != len(tc.wantAlerts) {
				t.Fatalf("alerts = %+v", r.Alerts)
			}
			for i, w := range tc.wantAlerts {
				if got := r.Alerts[i].Severity + ":" + r.Alerts[i].Key; got != w {
					t.Errorf("alert %d = %q, want %q", i, got, w)
				}
			}
		})
	}
}

func TestValidate_QCFG4_NilKnownAcceptsAny(t *testing.T) {
	r := Validate(Section{Interfaces: map[string]InterfaceSection{"x": {}}}, nil)
	if len(r.Errors) != 0 {
		t.Fatal(r.Errors)
	}
}

func TestValidate_QCFG4_Deterministic(t *testing.T) {
	s := Section{Tuning: map[string]any{"b.x": 1, "a.x": 1, "c.x": 1}}
	for n := 0; n < 20; n++ {
		r := Validate(s, nil)
		if r.Errors[0].Key != "a.x" || r.Errors[1].Key != "b.x" || r.Errors[2].Key != "c.x" {
			t.Fatalf("order: %+v", r.Errors)
		}
	}
}

func TestEffective_QCFG4_DefaultsWrittenBack(t *testing.T) {
	s := Section{
		Tuning:     map[string]any{"net.core.netdev_budget": 900},
		Interfaces: map[string]InterfaceSection{"ha0": {IPv6: &IPv6{AcceptRA: i64(2)}}},
		Dangerous:  map[string]any{"vm.swappiness": 1},
	}
	got := map[string]Setting{}
	for _, st := range Effective(s) {
		got[st.Key] = st
	}
	want := map[string]Setting{
		"net.core.netdev_budget":          {"net.core.netdev_budget", int64(900), "admin"},
		"net.core.netdev_max_backlog":     {"net.core.netdev_max_backlog", int64(5000), "default"},
		"net.ipv6.conf.ha0.accept_ra":     {"net.ipv6.conf.ha0.accept_ra", int64(2), "admin"},
		"net.ipv6.conf.ha0.addr_gen_mode": {"net.ipv6.conf.ha0.addr_gen_mode", int64(0), "default"},
		"vm.swappiness":                   {"vm.swappiness", 1, "dangerous"},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %+v, want %+v", k, got[k], w)
		}
	}
	for k := range got {
		if strings.Contains(k, IfPlaceholder) || (strings.Contains(k, ".conf.") && strings.Contains(k, "ha0") == false && strings.Count(k, ".") > 4 && !strings.Contains(k, "all") && !strings.Contains(k, "default")) {
			t.Errorf("unexpected key %s", k)
		}
	}
}

// TestCatalogue_RNET7_CoversGoldens: every key the renderer writes in the goldens is in the catalogue.
func TestCatalogue_RNET7_CoversGoldens(t *testing.T) {
	files, _ := filepath.Glob("../../reference/golden/*/etc__sysctl.d__90-dmz.conf")
	if len(files) == 0 {
		t.Skip("no goldens")
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			k, _, _ := strings.Cut(l, "=")
			k = strings.TrimSpace(k)
			if !keyInCatalogue(k) {
				t.Errorf("%s: key %q is not in the catalogue", f, k)
			}
		}
		fh.Close()
	}
}

func TestCatalogue_QCFG4_CriticalIsCore(t *testing.T) {
	for _, e := range Catalogue {
		if e.Group == Tunable && e.Core {
			t.Errorf("%s: tunable and core", e.Key)
		}
		if e.Requirement == "" {
			t.Errorf("%s: no requirement", e.Key)
		}
	}
}
