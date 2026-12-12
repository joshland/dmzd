// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"net/netip"
	"testing"
	"time"

	electorhost "git.ashbyte.com/Firewallers/dmzd/internal/ha/elector/host"
)

// R-SPLIT-11, R-ELECT-17, R-SPLIT-4: a split node elects one election per slice, at 150 for its own slices and 100 for the peer's, each slice's
// LAN VIPs then its WAN VIP, over the HA link and every LAN zone to the peer's fixed link-local; the WAN is never a path.
func TestSplitConfig_RSPLIT11_OneElectionPerSliceOverTheLinkLocalPaths(t *testing.T) {
	for _, c := range []struct {
		example, node, peer string
		peerLL              string
		prio                map[string]int
	}{
		{"gateway-split-ha.yml", "primary", "secondary", "fe80::2", map[string]int{"a": 150, "b": 100}},
		{"gateway-split-ha-secondary.yml", "secondary", "primary", "fe80::1", map[string]int{"a": 100, "b": 150}},
	} {
		t.Run(c.node, func(t *testing.T) {
			m, err := LoadConfig(root(t, c.example, nil), "")
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := SplitConfig(m, []byte("k"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Node != c.node || cfg.Peer != c.peer || cfg.Pair != "20" {
				t.Errorf("node %q peer %q pair %q", cfg.Node, cfg.Peer, cfg.Pair)
			}
			ll := netip.MustParseAddr(c.peerLL)
			want := []electorhost.Path{{Dev: "ha0", Peer: ll}, {Dev: "lan0", Peer: ll}}
			if len(cfg.Paths) != len(want) {
				t.Fatalf("paths %v, want %v", cfg.Paths, want)
			}
			for i := range want {
				if cfg.Paths[i] != want[i] {
					t.Errorf("path %d: %v, want %v", i, cfg.Paths[i], want[i])
				}
				if cfg.Paths[i].Dev == "wan0" {
					t.Errorf("the WAN is a heartbeat path (R-ELECT-17)")
				}
			}
			if len(cfg.Elections) != 2 {
				t.Fatalf("elections %v", cfg.Elections)
			}
			vips := map[string][]electorhost.VIP{
				"a": {{Prefix: netip.MustParsePrefix("10.30.0.2/24"), Dev: "lan0"}, {Prefix: netip.MustParsePrefix("203.0.113.3/29"), Dev: "wan0"}},
				"b": {{Prefix: netip.MustParsePrefix("10.30.0.3/24"), Dev: "lan0"}, {Prefix: netip.MustParsePrefix("203.0.113.4/29"), Dev: "wan0"}},
			}
			for _, e := range cfg.Elections {
				if e.Priority != c.prio[e.Name] {
					t.Errorf("slice %s priority %d, want %d", e.Name, e.Priority, c.prio[e.Name])
				}
				if len(e.VIPs) != len(vips[e.Name]) {
					t.Fatalf("slice %s VIPs %v", e.Name, e.VIPs)
				}
				for i, v := range vips[e.Name] {
					if e.VIPs[i] != v {
						t.Errorf("slice %s VIP %d: %v, want %v (LAN first, then WAN)", e.Name, i, e.VIPs[i], v)
					}
				}
			}
		})
	}
	m, err := LoadConfig(root(t, "gateway-ha-vpn.yml", nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SplitConfig(m, nil); err == nil {
		t.Error("a VIP pair got a split configuration")
	}
}

// R-ELECT-18 (R-HA-3's fall and rise): the WAN check goes down after fall failed probes in a row and up after two answers.
func TestWanCheck_RELECT18_FallAndRise(t *testing.T) {
	for _, c := range []struct {
		name string
		fall int
		seq  []bool
		down bool
	}{
		{"fresh", 3, nil, false},
		{"two failures stay up", 3, []bool{false, false}, false},
		{"three failures go down", 3, []bool{false, false, false}, true},
		{"a success between resets", 3, []bool{false, false, true, false, false}, false},
		{"fall 1", 1, []bool{false}, true},
		{"one answer is not enough", 3, []bool{false, false, false, true}, true},
		{"two answers bring it up", 3, []bool{false, false, false, true, true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &wanCheck{fall: c.fall}
			for _, ok := range c.seq {
				w.observe(ok)
			}
			if w.isDown() != c.down {
				t.Errorf("down %v, want %v", w.isDown(), c.down)
			}
		})
	}
}

// R-SPLIT-5: with ha.preempt true a returning owner takes its slice back only after the 300 s hold-down; without it there is no preemption.
func TestSplitConfig_RSPLIT5_PreemptIsAutomaticFailbackAfterAHoldDown(t *testing.T) {
	for _, c := range []struct {
		preempt bool
		delay   time.Duration
	}{{false, 0}, {true, 300 * time.Second}} {
		m, err := LoadConfig(root(t, "gateway-split-ha.yml", nil), "")
		if err != nil {
			t.Fatal(err)
		}
		m.Ha.Preempt = c.preempt
		cfg, err := SplitConfig(m, []byte("k"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Preempt != c.preempt || cfg.PreemptDelay != c.delay {
			t.Errorf("preempt %v: got preempt %v delay %v, want delay %v", c.preempt, cfg.Preempt, cfg.PreemptDelay, c.delay)
		}
	}
}
