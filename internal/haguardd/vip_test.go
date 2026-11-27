// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
)

// vipV2 is the VIP example in d (schema 2, with ha.sync_key_file since Q-HA-27) with the key kept or, when withKey is false, taken out
// (a validated document needs it, so the no-key case is the daemon's own startup refusal, not a config the validator accepts).
func vipV2(d string, withKey bool) {
	p := filepath.Join(d, "etc/dmz/gateway.yml")
	b, _ := os.ReadFile(p)
	text := string(b)
	if !withKey {
		text = strings.Replace(text, "  sync_key_file: /etc/dmz/ha/sync.key", "", 1)
	}
	_ = os.WriteFile(p, []byte(text), 0o644)
}

func TestBuildConfig_QHA18_VipPairHasAGuard(t *testing.T) {
	d := root(t, "gateway-ha-vpn.yml", nil)
	vipV2(d, true)
	m, err := LoadConfig(d, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.Ha.Shared != nil {
		t.Fatal("not a VIP pair")
	}
	cfg, keyFile, err := BuildConfig(m)
	if err != nil {
		t.Fatal(err)
	}
	want := ha.Config{
		Settings: ha.Settings{Role: "primary", Mode: "manual"}, HAPeer: "192.168.255.2", HAAddr: "192.168.255.1", LANName: m.Lan0().Name,
		WANName: m.Wan.Name, SyncPort: 7307, HasDHCP: cfg.HasDHCP, NoLease: true, WANGateway: "203.0.113.1", WANFall: 3, KeaNative: true, OverlayPeer: cfg.OverlayPeer, OverlayIface: "wgha0", // R-SW-44
	}
	if cfg != want || keyFile != "/etc/dmz/ha/sync.key" {
		t.Errorf("got %+v %q", cfg, keyFile)
	}
}

// A VIP pair's guard steps the same machine; with no peer LAN address it pings no LAN path (Q-HA-18).
func TestGuard_QHA18_VipPairRunsTheMachine(t *testing.T) {
	d := root(t, "gateway-ha-vpn.yml", nil)
	vipV2(d, true)
	m, _ := LoadConfig(d, "")
	cfg, _, _ := BuildConfig(m)
	sys := NewSystem("127.0.0.1:1", &safeBuf{})
	var pinged []string
	var mu sync.Mutex
	sys.Exec = func(argv []string, _ time.Duration) (int, error) {
		mu.Lock()
		pinged = append(pinged, strings.Join(argv, " "))
		mu.Unlock()
		return 1, nil
	}
	clk := &fakeClock{t: 1000}
	g := ha.NewGuard(cfg, []byte(strings.TrimSpace(keyText)), clk, sys)
	for i := 0; i < 5; i++ {
		g.Tick()
		clk.Sleep(time.Second)
	}
	mach := g.Machine()
	if mach.Phase != ha.PhaseReady || mach.Hold {
		t.Errorf("a silent peer must release the node: phase %s hold %v (%s)", mach.Phase, mach.Hold, mach.Reason)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range pinged {
		if strings.Contains(p, "-I "+cfg.LANName) {
			t.Errorf("a LAN ping without ha.peer_lan: %s", p)
		}
	}
}
