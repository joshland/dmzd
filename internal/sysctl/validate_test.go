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
	for _, st := range Effective(s, nil) {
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

func TestValidate_QCFG4_TunableWarn(t *testing.T) {
	cases := []struct {
		key     string
		val     any
		monitor bool
	}{
		{"net.ipv4.icmp_echo_ignore_broadcasts", 0, false},
		{"net.ipv4.tcp_syncookies", 0, false},
		{"net.ipv6.conf.all.use_tempaddr", 2, false},
		{"net.ipv6.conf.default.use_tempaddr", 1, false},
		{"net.netfilter.nf_conntrack_acct", 1, true},
		{"net.netfilter.nf_conntrack_timestamp", 1, true},
	}
	for _, tc := range cases {
		t.Run("warns "+tc.key, func(t *testing.T) {
			r := Validate(Section{Tuning: map[string]any{tc.key: tc.val}}, nil)
			if len(r.Errors) != 0 || len(r.Alerts) != 0 || len(r.Warnings) != 1 {
				t.Fatalf("%+v", r)
			}
			w := r.Warnings[0]
			if w.Severity != SevWarning || w.Key != tc.key {
				t.Errorf("%+v", w)
			}
			if tc.monitor && !strings.Contains(w.Message, "monitor.detail") {
				t.Errorf("message lacks monitor.detail: %s", w.Message)
			}
			r = Validate(Section{Tuning: map[string]any{tc.key: tc.val}, Silence: []string{tc.key}}, nil)
			if len(r.Errors)+len(r.Alerts)+len(r.Warnings) != 0 {
				t.Errorf("silenced key still reports: %+v", r)
			}
		})
	}
	t.Run("out of range is an error, not a warning", func(t *testing.T) {
		r := Validate(Section{Tuning: map[string]any{"net.ipv4.tcp_syncookies": 5}}, nil)
		if len(r.Errors) != 1 || len(r.Warnings) != 0 {
			t.Fatalf("%+v", r)
		}
	})
}

func TestValidate_QCFG4_Silence(t *testing.T) {
	tests := []struct {
		name string
		s    Section
		want string
	}{
		{"critical key", Section{Silence: []string{"net.ipv4.ip_forward"}}, "cannot be silenced"},
		{"plain tunable key", Section{Silence: []string{"net.core.netdev_budget"}}, "cannot be silenced"},
		{"unknown key", Section{Silence: []string{"vm.swappiness"}}, "not in the catalogue"},
		{"key under dangerous", Section{Silence: []string{"net.ipv4.tcp_syncookies"}, Dangerous: map[string]any{"net.ipv4.tcp_syncookies": 0}}, "cannot be silenced"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Validate(tc.s, nil)
			if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Message, tc.want) {
				t.Fatalf("%+v", r.Errors)
			}
		})
	}
	t.Run("silence never hides a dangerous alert", func(t *testing.T) {
		r := Validate(Section{Silence: []string{"net.ipv4.tcp_syncookies"}, Dangerous: map[string]any{"net.ipv4.ip_forward": 0}}, nil)
		if len(r.Alerts) != 1 || r.Alerts[0].Severity != SevCritical {
			t.Fatalf("%+v", r)
		}
	})
}

func TestEffective_QCFG4_Overrides(t *testing.T) {
	s := Section{Tuning: map[string]any{"net.core.netdev_budget": 900, "net.ipv4.tcp_syncookies": 0}}
	ov := map[string]any{
		"net.ipv4.conf.all.rp_filter": int64(2),
		"net.core.netdev_budget":      int64(1234), // tunable: admin wins
		"net.ipv4.tcp_syncookies":     int64(1),
	}
	got := map[string]Setting{}
	for _, st := range Effective(s, ov) {
		got[st.Key] = st
	}
	want := map[string]Setting{
		"net.ipv4.conf.all.rp_filter": {"net.ipv4.conf.all.rp_filter", int64(2), "feature"},
		"net.core.netdev_budget":      {"net.core.netdev_budget", int64(900), "admin"},
		"net.ipv4.tcp_syncookies":     {"net.ipv4.tcp_syncookies", int64(0), "admin"},
		"net.ipv4.ip_forward":         {"net.ipv4.ip_forward", int64(1), "default"},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %+v, want %+v", k, got[k], w)
		}
	}
	for _, st := range Effective(Section{Tuning: map[string]any{"net.ipv4.conf.all.rp_filter": 0}}, ov) {
		if st.Key == "net.ipv4.conf.all.rp_filter" && st.Source != "feature" {
			t.Errorf("critical override lost: %+v", st)
		}
	}
}

func TestEffective_QCFG4_OrderDeterministic(t *testing.T) {
	s := Section{Dangerous: map[string]any{"b": 1, "a": 1}, Interfaces: map[string]InterfaceSection{"z0": {}, "a0": {}}}
	ov := map[string]any{"net.ipv4.conf.all.rp_filter": 2, "net.netfilter.nf_conntrack_tcp_loose": 1}
	first := Effective(s, ov)
	for n := 0; n < 20; n++ {
		got := Effective(s, ov)
		if len(got) != len(first) {
			t.Fatal("length differs")
		}
		for i := range got {
			if got[i] != first[i] {
				t.Fatalf("order differs at %d", i)
			}
		}
	}
}

// R-SEC-60. TestDangerous_RSEC60_NoProgramAndPlainValues: sysctl.dangerous never sets a kernel setting that runs a program or writes a file as root, a key is
// one setting, and a text value is numbers and words.
func TestDangerous_RSEC60_NoProgramAndPlainValues(t *testing.T) {
	for _, tc := range []struct {
		key string
		val any
		ok  bool
	}{
		{"net.ipv4.tcp_congestion_control", "bbr", true},
		{"net.ipv4.tcp_rmem", "4096 87380 6291456", true},
		{"vm.swappiness", 10, true},
		{"-net.ipv4.conf.eth0/100.rp_filter", 2, true},
		{"kernel.core_pattern", "|/usr/bin/x", false},
		{"kernel.core_pattern", "core", false},
		{"kernel.modprobe", "/tmp/x", false},
		{"kernel/modprobe", "/tmp/x", false},
		{"kernel.poweroff_cmd", "x", false},
		{"kernel.usermodehelper.bset", "4294967295 4294967295", false},
		{"net.*.rp_filter", 2, false},
		{"a = b", 1, false},
		{"net.ipv4.tcp_congestion_control", "bbr; x", false},
		{"net.ipv4.tcp_congestion_control", "a  b", false},
		{"net.ipv4.tcp_congestion_control", "/x", false},
	} {
		r := Validate(Section{Dangerous: map[string]any{tc.key: tc.val}}, nil)
		refused := false
		for _, f := range r.Errors {
			refused = refused || f.Requirement == "R-SEC-60"
		}
		if refused == tc.ok {
			t.Errorf("%s = %v: refused=%v, want %v (%v)", tc.key, tc.val, refused, !tc.ok, r.Errors)
		}
	}
}
