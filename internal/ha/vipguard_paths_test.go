// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func overlayGuard(t *testing.T, gateway bool) *testGuard {
	t.Helper()
	return newTestGuard(t, "primary", func(c *Config) {
		c.Settings = Settings{Role: "primary", Mode: "manual"}
		c.Witness, c.PeerLAN, c.NoLease = "", "", true
		c.OverlayPeer, c.OverlayIface = "fd00:1::2", "wgha0"
		if gateway {
			c.WANGateway = "203.0.113.1"
		}
	})
}

func (tg *testGuard) setPing(key string, up bool) {
	tg.sys.mu.Lock()
	tg.sys.pings[key] = up
	tg.sys.mu.Unlock()
}

// R-HA-25 class overlay: the overlay's inner peer address is a path once the interface exists (none before the pin); it is damped and reported with its own
// alarm, and it never takes part in the decision about the peer: a suppressed overlay beside a trusted HA link neither fails safe nor holds the machine.
func TestOverlay_RHA25_PathIsObservedDampedAndNeverDecides(t *testing.T) {
	tg := overlayGuard(t, false)
	tg.setHALink(true)
	tg.setPing("fd00:1::2 wgha0", true)
	tg.tick()
	if _, ok := tg.dampPathMaybe("overlay"); ok {
		t.Fatal("an overlay path before the interface exists")
	}
	tg.sys.setFile("/sys/class/net/wgha0", "")
	tg.tick()
	if p := tg.dampPath(t, "overlay"); p["class"] != "overlay" || p["damped"] != true {
		t.Fatalf("%v", p)
	}
	for i := 0; i < 3; i++ {
		tg.setPing("fd00:1::2 wgha0", false)
		tg.tick()
		tg.tick()
		tg.setPing("fd00:1::2 wgha0", true)
		tg.tick()
		tg.tick()
	}
	if p := tg.dampPath(t, "overlay"); p["flapping"] != true || p["damped"] != false || p["raw"] != true {
		t.Fatalf("a flapping overlay is held: %v", p)
	}
	if !strings.Contains(tg.alarms(t), `"id":"AL-HA-25","subject":"overlay"`) {
		t.Errorf("no AL-HA-25 for the overlay: %s", tg.alarms(t))
	}
	if tg.guard.Machine().FailSafe {
		t.Error("a suppressed overlay put the machine in fail-safe: it is not a heartbeat path")
	}
	if o := tg.guard.Machine().Obs; o.Overlay == nil || *o.Overlay || !o.haUp() {
		t.Errorf("the machine sees the damped overlay down and the HA link up: %+v", o)
	}
}

// R-HA-25 class wan, R-HA-33: the guard writes the damped WAN verdict that keepalived tracks: a real down is 1 at once, a flapping gateway stays 1 until it
// is stable (the file is not rewritten every flap), and it never reaches the machine's view of the peer.
func TestWAN_RHA25_VerdictFileFollowsTheDampedGateway(t *testing.T) {
	tg := overlayGuard(t, true)
	tg.setHALink(true)
	tg.setPing("203.0.113.1 wan0", true)
	tg.tick()
	if v, _ := tg.sys.get(paths.HAWanFile); v != "0\n" {
		t.Fatalf("a gateway that answers is trusted: %q", v)
	}
	tg.setPing("203.0.113.1 wan0", false)
	tg.tick()
	tg.tick()
	tg.guard.Tick()
	if v, _ := tg.sys.get(paths.HAWanFile); v != "1\n" {
		t.Fatalf("a real down (the third missed ping, Q-HA-34) is acted on in the tick it is seen: %q", v)
	}
	tg.clock.Sleep(1e9)
	for i := 0; i < 3; i++ {
		tg.setPing("203.0.113.1 wan0", true)
		tg.tick()
		tg.tick()
		tg.setPing("203.0.113.1 wan0", false)
		tg.tick()
		tg.tick()
		tg.tick()
	}
	tg.setPing("203.0.113.1 wan0", true)
	tg.tick()
	if v, _ := tg.sys.get(paths.HAWanFile); v != "1\n" {
		t.Fatalf("a flapping gateway is held down although it answers right now: %q", v)
	}
	if p := tg.dampPath(t, "wan"); p["class"] != "wan" || p["raw"] != true || p["damped"] != false {
		t.Fatalf("%v", p)
	}
	for i := 0; i < 400; i++ {
		tg.tick()
		if v, _ := tg.sys.get(paths.HAWanFile); v == "0\n" {
			break
		}
	}
	if v, _ := tg.sys.get(paths.HAWanFile); v != "0\n" {
		t.Fatalf("the gateway is trusted again after the suppression ends: %q", v)
	}
	if o := tg.guard.Machine().Obs; o.WAN == nil || !*o.WAN || tg.guard.Machine().FailSafe {
		t.Errorf("%+v", o)
	}
}

// Q-HA-34: one or two lost echoes under load are not a WAN failure. The WAN input is down at the ha.wan_check.fall-th consecutive missed ping (default 3),
// an answer in between starts the count again, and ha.wan_check.fall 1 is the old behaviour (down at the first miss).
func TestWAN_RHA25_QHA34_FallConsecutiveMissesMakeTheWANDown(t *testing.T) {
	cases := []struct {
		name  string
		fall  int
		pings string // one tick each: + answers, - missed
		want  string // the verdict file after each tick
	}{
		{"default: two misses and an answer move nothing", 0, "+--+--+", "0000000"},
		{"default: the third miss in a row is down at once", 0, "+---", "0001"},
		{"default: an answer ends the count, then three more", 0, "+--+---", "0000001"},
		{"fall 1: the first miss is down", 1, "+-", "01"},
		{"fall 5", 5, "+-----", "000001"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tg := newTestGuard(t, "primary", func(cf *Config) {
				cf.Settings = Settings{Role: "primary", Mode: "manual"}
				cf.Witness, cf.PeerLAN, cf.NoLease = "", "", true
				cf.WANGateway, cf.WANFall = "203.0.113.1", c.fall
			})
			tg.setHALink(true)
			got := ""
			for _, p := range c.pings {
				tg.setPing("203.0.113.1 wan0", p == '+')
				tg.tick()
				v, _ := tg.sys.get(paths.HAWanFile)
				got += strings.TrimSpace(v)
			}
			if got != c.want {
				t.Errorf("pings %s: verdicts %s, want %s", c.pings, got, c.want)
			}
		})
	}
}

// A pair with no WAN gateway to watch writes no verdict file (keepalived's init_file applies).
func TestWAN_RHA25_NoGatewayNoFile(t *testing.T) {
	tg := overlayGuard(t, false)
	tg.setHALink(true)
	tg.tick()
	if _, ok := tg.sys.get(paths.HAWanFile); ok {
		t.Error("a WAN verdict without a gateway")
	}
}
