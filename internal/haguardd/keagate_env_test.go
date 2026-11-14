// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// TestGateFromEnv_RHA33: the gate is wired only when DMZ_KEA_GATE asks for it (opt-in, "default" or a command pair) (R-SW-43), and a value that cannot be a command pair is refused (the guard runs without).
func TestGateFromEnv_RHA33(t *testing.T) {
	for _, c := range []struct {
		in      string
		off     bool
		want    KeaGateCommands
		wantErr bool
	}{
		{in: "", off: true},
		{in: "  ", off: true},
		{in: "default"},
		{in: "off", off: true},
		{in: "ha-maintenance-cancel, ha-maintenance-start", want: KeaGateCommands{Hold: "ha-maintenance-cancel", Release: "ha-maintenance-start"}},
		{in: "only-one", off: true, wantErr: true},
		{in: "a,", off: true, wantErr: true},
		{in: `a"b,c`, off: true, wantErr: true},
		{in: "a b,c", off: true, wantErr: true},
	} {
		g, err := GateFromEnv(c.in, "/r")
		if (err != nil) != c.wantErr || (g == nil) != c.off {
			t.Errorf("%q: gate %v err %v", c.in, g, err)
			continue
		}
		if g != nil && c.want != (KeaGateCommands{}) {
			if k := g.(KeaSocketGate); k.Cmds != c.want || k.Root != "/r" {
				t.Errorf("%q: %+v", c.in, k)
			}
		}
	}
}

// TestRun_RHA33_WiresTheKeaGate: the daemon hands the gate to the guard of a pair that serves DHCP, and to no guard that was given none.
func TestRun_RHA33_WiresTheKeaGate(t *testing.T) {
	for _, withGate := range []bool{true, false} {
		d := root(t, "gateway-ha-shared-wan.yml", nil)
		gate := KeaSocketGate{Root: d, Cmds: KeaGateCommands{Hold: "h", Release: "r"}}
		sigs := make(chan os.Signal, 1)
		var got ha.KeaGate
		o := Options{Root: d, Clock: &fakeClock{t: float64(time.Now().Unix())}, Stderr: &safeBuf{}, Signals: sigs,
			Exec:    func([]string, time.Duration) (int, error) { return 1, nil },
			Listen:  func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") },
			Notify:  func(string) {},
			Started: func(g *ha.Guard) { got = g.KeaGate; sigs <- syscall.SIGTERM }}
		if withGate {
			o.KeaGate = gate
		}
		if rc := Run(o); rc != 0 {
			t.Fatalf("rc %d", rc)
		}
		if withGate && got != ha.KeaGate(gate) || !withGate && got != nil {
			t.Errorf("withGate %v: guard has %v", withGate, got)
		}
	}
}

// TestBuildConfig_RSW43_KeaNativeUntilPaired: Kea HA is on the overlay only once the pair is paired; before, the guard has nothing to gate (KeaNative),
// after the pin it gates (Q-HA-28 option Z).
func TestBuildConfig_RSW43_KeaNativeUntilPaired(t *testing.T) {
	d := root(t, "gateway-ha-vpn.yml", nil)
	m, err := LoadConfig(d, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _, err := BuildConfig(m); err != nil || !cfg.KeaNative {
		t.Fatalf("unpaired: KeaNative %v err %v", cfg.KeaNative, err)
	}
	if _, _, _, err := pairing.LoadOrCreateKey(filepath.Join(d, paths.HAPairKey), rand.New(rand.NewSource(3))); err != nil {
		t.Fatal(err)
	}
	_, peerPub, _ := pairing.NewKey(rand.New(rand.NewSource(1)))
	if err := pairing.SavePin(filepath.Join(d, paths.HAPeerPin), pairing.Pin{Peer: peerPub, LL: "fe80::2%ha0"}); err != nil {
		t.Fatal(err)
	}
	if m, err = LoadConfig(d, ""); err != nil {
		t.Fatal(err)
	}
	if cfg, _, err := BuildConfig(m); err != nil || cfg.KeaNative {
		t.Errorf("paired: KeaNative %v err %v", cfg.KeaNative, err)
	}
}
