// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"testing"
)

type fakeGate struct {
	calls []bool
	fail  bool
}

func (f *fakeGate) Hold(h bool) error {
	f.calls = append(f.calls, h)
	if f.fail {
		return errors.New("no socket")
	}
	return nil
}

func TestKeaGateWanted_RHA33(t *testing.T) {
	for _, c := range []struct {
		name string
		dhcp bool
		o    Obs
		want bool
	}{
		{"standby hears the HA ping", true, Obs{VRRP: "BACKUP", HAPing: true}, true},
		{"standby hears a link-local path", true, Obs{VRRP: "BACKUP", LL: []LLState{{Iface: "ha0", Up: true}}}, true},
		{"standby hears the sync channel only", true, Obs{VRRP: "BACKUP", Peer: &PeerState{VRRP: "MASTER"}}, true},
		{"standby with a dead peer is released", true, Obs{VRRP: "BACKUP"}, false},
		{"a LAN-only path is not native", true, Obs{VRRP: "BACKUP", LANPing: true}, false},
		{"the active node never holds its own Kea", true, Obs{VRRP: "MASTER", HAPing: true}, false},
		{"no DHCP, no gate", false, Obs{VRRP: "BACKUP", HAPing: true}, false},
	} {
		if got := KeaGateWanted(c.dhcp, c.o); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// TestKeaGate_RHA33_HoldsWhileTheNativePathLivesAndReleasesWhenItDies: the fake clock steps the guard; the overlay being down is invisible to the gate,
// so the hold stays; a dead peer releases it in the same tick; the call is made once per change, and repeated while it fails.
func TestKeaGate_RHA33_HoldsWhileTheNativePathLivesAndReleasesWhenItDies(t *testing.T) {
	tg := newTestGuard(t, "secondary", func(c *Config) { c.HasDHCP = true })
	gate := &fakeGate{}
	tg.guard.KeaGate = gate
	tg.sys.setFile("/run/dmz/ha.state", "BACKUP\n")
	step := func() { tg.guard.Tick(); tg.clock.Sleep(1e9) }

	tg.sys.pings["10.254.0.2 "] = true // the peer answers on the HA link
	step()
	step()
	if len(gate.calls) != 1 || !gate.calls[0] {
		t.Fatalf("one hold expected, got %v", gate.calls)
	}
	tg.sys.pings["10.254.0.2 "] = false // every native path is gone: the peer is dead
	step()
	if len(gate.calls) != 2 || gate.calls[1] {
		t.Fatalf("a release expected in the same tick, got %v", gate.calls)
	}
	step()
	if len(gate.calls) != 2 {
		t.Fatalf("no repeated call without a change: %v", gate.calls)
	}

	gate.fail = true // Kea unreachable: the verdict is repeated only after the back-off, never every tick
	tg.sys.pings["10.254.0.2 "] = true
	step()
	step()
	if len(gate.calls) != 3 {
		t.Fatalf("a failed call must not be repeated inside the back-off: %v", gate.calls)
	}
	for i := 0; i < GateRetry; i++ {
		step()
	}
	if len(gate.calls) != 4 {
		t.Fatalf("a failed call must be repeated after the back-off: %v", gate.calls)
	}
	gate.fail = false
	for i := 0; i < GateRetry; i++ {
		step()
	}
	if len(gate.calls) != 5 || !gate.calls[4] {
		t.Fatalf("hold again expected: %v", gate.calls)
	}
}

// Without a configured gate nothing happens (the default of every daemon until the rig has shown the mechanism).
func TestKeaGate_RHA33_NilGateIsInert(t *testing.T) {
	tg := newTestGuard(t, "secondary", func(c *Config) { c.HasDHCP = true })
	tg.sys.pings["10.254.0.2 "] = true
	tg.guard.Tick()
}

// TestKeaGate_RSW43_NativeKeaIsNeverGated: while Kea HA is not on the overlay (KeaNative: not paired) an overlay outage cannot cut it, so the gate
// holds nothing; with the overlay carrying it the same observations hold (Q-HA-28 option Z).
func TestKeaGate_RSW43_NativeKeaIsNeverGated(t *testing.T) {
	for _, native := range []bool{true, false} {
		tg := newTestGuard(t, "secondary", func(c *Config) { c.HasDHCP = true; c.KeaNative = native })
		gate := &fakeGate{}
		tg.guard.KeaGate = gate
		tg.sys.setFile("/run/dmz/ha.state", "BACKUP\n")
		tg.sys.pings["10.254.0.2 "] = true
		for i := 0; i < 3; i++ {
			tg.guard.Tick()
			tg.clock.Sleep(1e9)
		}
		held := len(gate.calls) > 0 && gate.calls[len(gate.calls)-1]
		if held == native {
			t.Errorf("native %v: calls %v", native, gate.calls)
		}
	}
}
