// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
)

// withDamping adds an ha.damping block to the VIP example of the root d (the keys sit under ha: after vrid).
func withDamping(d, block string) {
	p := filepath.Join(d, "etc/dmz/gateway.yml")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(b), "  vrid: 10\n", "  vrid: 10\n  damping:\n"+block, 1)), 0o644)
}

// R-HA-25 rule 5, R-HA-30: the guard reads ha.damping from the document: keys that are set replace the class defaults, keys that are not keep them, and a
// pair without the section runs the defaults (a nil DampConfig).
func TestBuildConfig_RHA25_DampingKeys(t *testing.T) {
	d := root(t, "gateway-ha-vpn.yml", nil)
	vipV2(d, true)
	m, err := LoadConfig(d, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := BuildConfig(m)
	if err != nil || cfg.Damping != nil {
		t.Fatalf("no ha.damping: %+v %v", cfg.Damping, err)
	}

	d = root(t, "gateway-ha-vpn.yml", nil)
	vipV2(d, true)
	withDamping(d, "    ha_link: {half_life: 30, hold_up: 2, suppress: 3000}\n    role_limit: {changes: 2, window: 120}\n")
	m, err = LoadConfig(d, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err = BuildConfig(m)
	if err != nil || cfg.Damping == nil {
		t.Fatalf("%+v %v", cfg.Damping, err)
	}
	got := cfg.Damping.Classes[damp.ClassHALink]
	want := damp.Defaults(damp.ClassHALink)
	want.HalfLife, want.HoldUp, want.Suppress, want.MaxSuppress = 30*time.Second, 2*time.Second, 3000, 120*time.Second
	if got != want {
		t.Errorf("ha_link %+v, want %+v", got, want)
	}
	if hb := cfg.Damping.Classes[damp.ClassHeartbeat]; hb != damp.Defaults(damp.ClassHeartbeat) {
		t.Errorf("a class the document does not mention keeps its defaults: %+v", hb)
	}
	if lim := cfg.Damping.Limiter; lim != (damp.LimiterParams{N: 2, Window: 2 * time.Minute, Cooldown: 30 * time.Minute}) {
		t.Errorf("limiter %+v", lim)
	}
	if err := (ha.DampConfig{Classes: cfg.Damping.Classes, Limiter: cfg.Damping.Limiter}).Validate(); err != nil {
		t.Errorf("the set the document gives cannot work: %v", err)
	}
}

// R-HA-25 classes overlay and wan: a link-local pair's overlay peer is an input of the guard; a VIP pair with a gateway WAN hands the gateway to the guard,
// and a shared-WAN pair does not (its WAN is the lease's, behind the pivot).
func TestBuildConfig_RHA25_OverlayAndWanInputs(t *testing.T) {
	d := root(t, "gateway-ha-vpn.yml", nil)
	vipV2(d, true)
	p := filepath.Join(d, "etc/dmz/gateway.yml")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(b), "  vrid: 10\n", "  vrid: 10\n", 1)), 0o644)
	m, err := LoadConfig(d, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := BuildConfig(m)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OverlayIface != "wgha0" || !strings.HasPrefix(cfg.OverlayPeer, "fd") || cfg.WANGateway != "203.0.113.1" {
		t.Errorf("overlay %q %q, gateway %q", cfg.OverlayIface, cfg.OverlayPeer, cfg.WANGateway)
	}
	d = root(t, "gateway-ha-shared-wan.yml", nil)
	m, _ = LoadConfig(d, "")
	if cfg, _, _ = BuildConfig(m); cfg.WANGateway != "" || cfg.OverlayPeer == "" { // every pair is link-local (R-SW-44): the overlay peer is always there; a shared-WAN pair has no keepalived gateway ping to move
		t.Errorf("a shared-WAN pair observes the overlay but no WAN gateway: %q %q", cfg.WANGateway, cfg.OverlayPeer)
	}
}

// Q-HA-34: the guard of a VIP pair with a gateway WAN gets ha.wan_check.fall, and the default 3 when the document does not set it.
func TestBuildConfig_QHA34_WanFall(t *testing.T) {
	for _, tc := range []struct {
		add  string
		want int
	}{{"", 3}, {"  wan_check: {fall: 5}\n", 5}, {"  wan_check: {fall: 1}\n", 1}} {
		d := root(t, "gateway-ha-vpn.yml", nil)
		vipV2(d, true)
		p := filepath.Join(d, "etc/dmz/gateway.yml")
		b, _ := os.ReadFile(p)
		_ = os.WriteFile(p, []byte(strings.Replace(string(b), "  vrid: 10\n", "  vrid: 10\n"+tc.add, 1)), 0o644)
		m, err := LoadConfig(d, "")
		if err != nil {
			t.Fatal(err)
		}
		cfg, _, err := BuildConfig(m)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.WANFall != tc.want {
			t.Errorf("%q: WANFall %d, want %d", tc.add, cfg.WANFall, tc.want)
		}
	}
}
