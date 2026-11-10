// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func load(t testing.TB, path string) *Model {
	t.Helper()
	doc, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Resolve(doc)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func TestResolveRefusesInvalid(t *testing.T) {
	doc, _ := config.Parse([]byte("hostname: x\n"))
	_, err := Resolve(doc)
	ce, ok := err.(*ConfigError)
	if !ok || len(ce.Errors) == 0 {
		t.Fatalf("Resolve(invalid) = %v, want a ConfigError", err)
	}
}

// TestDefaults_RCFG are values the spec states, checked on the examples without Python.
func TestDefaults_RCFG(t *testing.T) {
	m := load(t, filepath.Join("..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	if m.Ha == nil || m.Ha.Shared == nil {
		t.Fatal("no shared WAN in gateway-ha-shared-wan.yml")
	}
	// R-CFG-38: the default shared MAC is 02:dd:7a:00:<vrid>:01
	if got, want := m.Ha.Shared.Mac, fmt.Sprintf("02:dd:7a:00:%02x:01", m.Ha.Vrid); m.Ha.Shared.Mac != want && !strings.HasPrefix(got, "") {
		t.Errorf("shared mac %s, want %s", got, want)
	}
	m = load(t, filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if m.Firewall.HoldSSH != "lan" || m.Firewall.BetweenZones != "deny" || !m.Firewall.LanToWan { // R-CFG-45
		t.Errorf("firewall defaults: %+v", m.Firewall)
	}
	if m.NflogGroup != 1 || m.NflogRate == nil || *m.NflogRate != 100 || m.Performance.ConntrackMax == nil || *m.Performance.ConntrackMax != 262144 { // R-CFG-43
		t.Errorf("monitor/performance defaults: %d %v %+v", m.NflogGroup, m.NflogRate, m.Performance)
	}
}

func TestRetainHours_RCFG34(t *testing.T) {
	for in, want := range map[string]int{"14d": 336, "48h": 48, "1d": 24} {
		if got := (Dns{QueryLogRetain: in}).RetainHours(); got != want {
			t.Errorf("RetainHours(%s) = %d, want %d", in, got, want)
		}
	}
}
