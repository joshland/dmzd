// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
)

var wkey = bytes.Repeat([]byte("w"), 32)

type lat struct {
	mu sync.Mutex
	d  time.Duration
}

func (l *lat) add(d time.Duration) { l.mu.Lock(); l.d += d; l.mu.Unlock() }
func (l *lat) get() time.Duration  { l.mu.Lock(); defer l.mu.Unlock(); return l.d }

// the witness on loopback and two hooks (the primary and the secondary) against it
func hookPair(t *testing.T) (primary, secondary *LeaseHook, stopWitness func(), cancelAll func(), offset *lat) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	srv, err := witness.NewServerConfig(witness.Config{Pair: "17", Name: "w", Keys: [][]byte{wkey}, L: lease.DefaultL, G: lease.DefaultG})
	if err != nil {
		t.Fatal(err)
	}
	srv.Logf = nil
	wctx, wcancel := context.WithCancel(context.Background())
	go srv.Serve(wctx, pc)
	port := pc.LocalAddr().(*net.UDPAddr).Port
	wl := &model.WitnessLease{Addr: netip.MustParseAddr("127.0.0.1"), Port: int64(port), OnUnreachable: "block"}
	mk := func(name string) *LeaseHook {
		h := NewLeaseHook(wl, "17", name, wkey, func(string) {})
		h.Grace = 0
		return h
	}
	primary, secondary = mk("primary"), mk("secondary")
	offset = &lat{}
	for _, h := range []*LeaseHook{primary, secondary} {
		h := h
		h.Clock = func() time.Duration { return time.Since(h.client.Origin) + offset.get() }
	}
	ctx, cancel := context.WithCancel(context.Background())
	go primary.Run(ctx)
	go secondary.Run(ctx)
	return primary, secondary, wcancel, cancel, offset
}

func waitLease(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

// R-SW-29 (contract ha-lease 9.2, 9.3, 9.5): the guard's hook against a real witness on loopback: the holder obtains and keeps the lease; a standby is held while the peer
// lives; a dead holder's lease passes to the standby after the promise; a yielding holder releases and the standby takes the lease at once; the witness silent with the peer
// alive blocks and never fences; the witness and the peer lost fence the holder.
func TestLeaseHook_RSW29_HolderStandbyHandoverAndBlock(t *testing.T) {
	primary, secondary, stopWitness, cancel, offset := hookPair(t)
	defer cancel()
	defer stopWitness()
	alive := ha.Obs{VRRP: "MASTER", HAPing: true}
	standbyAlive := ha.Obs{VRRP: "BACKUP", HAPing: true}

	// 1. the holder obtains the lease and is not fenced
	waitLease(t, "the primary's lease", func() bool {
		lv := primary.Probe(alive, ha.PhaseReady)
		return primary.Epoch() != 0 && lv.Fence == "" && strings.Contains(lv.StatusJSON, `"state":"operational"`)
	})
	// 2. the standby is held while the peer lives, with the reason in its status
	lv := secondary.Probe(standbyAlive, ha.PhaseReady)
	if lv.Hold == "" || !strings.Contains(lv.StatusJSON, `"allowed":false`) {
		t.Errorf("a standby with a live peer is held: %+v", lv)
	}
	if secondary.takeover {
		t.Error("a standby does not ask for the lease while the peer lives")
	}
	// 3. the planned handover: the primary yields, releases at the witness; the secondary sees the yield and takes the lease at once
	yieldObs := ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "MASTER", Phase: ha.PhaseYield}}
	waitLease(t, "the primary's release", func() bool {
		primary.Probe(ha.Obs{VRRP: "MASTER", HAPing: true}, ha.PhaseYield)
		return primary.Epoch() == 0
	})
	waitLease(t, "the standby takes the lease at once after the yield", func() bool {
		lv := secondary.Probe(yieldObs, ha.PhaseReady)
		return lv.Hold == "" && secondary.Epoch() != 0
	})
	// 4. the old holder is stale if it renews with the old epoch: it asks again as a standby and is refused while the secondary renews
	secondary.Probe(ha.Obs{VRRP: "MASTER", HAPing: true}, ha.PhaseReady)
	if v := secondary.node.Evaluate(secondary.now(), lease.Inputs{PeerHeard: true}); !v.UseWAN {
		t.Errorf("the new holder uses the WAN: %+v", v)
	}
	// 5. the witness goes silent with the peer alive: blocked for the standby, never a fence for the holder
	stopWitness()
	time.Sleep(200 * time.Millisecond)
	offset.add(10 * time.Second) // 10 s without an answer (the nodes' clocks run on)
	holderObs := ha.Obs{VRRP: "MASTER", HAPing: true}
	for i := 0; i < 3; i++ {
		lv = secondary.Probe(holderObs, ha.PhaseReady)
		offset.add(time.Second)
	}
	if lv.Fence != "" {
		t.Errorf("a silent witness with the peer alive must not fence the holder: %q", lv.Fence)
	}
	if !strings.Contains(lv.StatusJSON, `"state":"unreachable"`) {
		t.Errorf("the status says unreachable: %s", lv.StatusJSON)
	}
	// 6. the witness and the peer lost: the holder fences (owner, question 2)
	lv = secondary.Probe(ha.Obs{VRRP: "MASTER"}, ha.PhaseReady)
	if lv.Fence == "" || !strings.Contains(lv.Fence, "fenced") {
		t.Errorf("witness and peer silent: the holder fences: %+v", lv)
	}
	// 7. the same standby view: with the witness unreachable the standby is blocked and does not ask
	lv = primary.Probe(ha.Obs{VRRP: "BACKUP"}, ha.PhaseReady)
	if lv.Hold == "" || primary.takeover {
		t.Errorf("a standby with an unreachable witness stays blocked: %+v takeover %v", lv, primary.takeover)
	}
}

func TestLeaseHook_RSW29_BootGraceKeepsALonePrimaryFromFencingAtBoot(t *testing.T) {
	wl := &model.WitnessLease{Addr: netip.MustParseAddr("127.0.0.1"), Port: 1, OnUnreachable: "block"}
	h := NewLeaseHook(wl, "17", "primary", wkey, func(string) {})
	// nothing answers and nobody is heard: the node would fence, but not inside the first minute
	if lv := h.Probe(ha.Obs{VRRP: "MASTER"}, ha.PhaseReady); lv.Fence != "" {
		t.Errorf("inside the boot grace a lone primary is not fenced: %q", lv.Fence)
	}
	h.Clock = func() time.Duration { return BootGrace + time.Second }
	if lv := h.Probe(ha.Obs{VRRP: "MASTER"}, ha.PhaseReady); lv.Fence == "" {
		t.Error("after the grace the same node is fenced (witness and peer lost)")
	}
}

func TestLeaseHook_RSW29_GracefulStopFencesFirstThenReleases(t *testing.T) {
	primary, secondary, stopWitness, cancel, _ := hookPair(t)
	defer cancel()
	defer stopWitness()
	waitLease(t, "the primary's lease", func() bool {
		primary.Probe(ha.Obs{VRRP: "MASTER", HAPing: true}, ha.PhaseReady)
		return primary.Epoch() != 0
	})
	done := make(chan struct{})
	vrrp := "MASTER"
	wanUp := true
	var mu sync.Mutex
	go func() { // the guard ticks while it stops: the machine fences, keepalived goes BACKUP
		for {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
				mu.Lock()
				v := vrrp
				mu.Unlock()
				mu.Lock()
				wan := wanUp
				mu.Unlock()
				lv := primary.Probe(ha.Obs{VRRP: v, HAPing: true, WANPresent: wan}, ha.PhaseReady)
				if lv.Fence != "" {
					mu.Lock()
					if vrrp == "MASTER" {
						vrrp = "BACKUP"                                                                           // the fence took effect: keepalived is no longer MASTER...
						go func() { time.Sleep(700 * time.Millisecond); mu.Lock(); wanUp = false; mu.Unlock() }() // ...and the pivot removes the device a little later
					}
					mu.Unlock()
				}
			}
		}
	}()
	defer close(done)
	primary.GracefulStop(5 * time.Second)
	if primary.Epoch() != 0 {
		t.Error("the lease was not given back")
	}
	mu.Lock()
	still := wanUp
	mu.Unlock()
	if still {
		t.Error("the lease was given back while the shared WAN device was still up (the knell comes after the node stopped using the WAN)")
	}
	// the standby can take it at once: the peer is "yielding" in the standby's eyes through its own state, here its heartbeat is still there
	waitLease(t, "the standby takes the lease", func() bool {
		lv := secondary.Probe(ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP", Phase: ha.PhaseFenced}}, ha.PhaseReady)
		return lv.Hold == ""
	})
}

// A cold start with the witness down: both nodes are up and none is MASTER. After the boot grace the primary goes active without a grant (no failover to block); the secondary stays held.
func TestLeaseHook_RSW29_ColdStartWithTheWitnessDownLetsThePrimaryUp(t *testing.T) {
	wl := &model.WitnessLease{Addr: netip.MustParseAddr("127.0.0.1"), Port: 1, OnUnreachable: "block"}
	both := ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}
	for _, c := range []struct {
		name  string
		node  string
		clock time.Duration
		obs   ha.Obs
		hold  bool
	}{
		{"primary inside the boot grace", "primary", time.Second, both, true},
		{"primary after the grace, nobody MASTER", "primary", BootGrace + time.Second, both, false},
		{"secondary after the grace stays held", "secondary", BootGrace + time.Second, both, true},
		{"primary after the grace but the peer is MASTER: a standby", "primary", BootGrace + time.Second, ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "MASTER"}}, true},
		{"primary after the grace, the peer silent: row 7, blocked", "primary", BootGrace + time.Second, ha.Obs{VRRP: "BACKUP"}, true},
	} {
		h := NewLeaseHook(wl, "17", c.node, wkey, func(string) {})
		h.Clock = func() time.Duration { return c.clock }
		h.node.Tick(0)
		h.node.Tick(c.clock) // never answered: unreachable
		lv := h.Probe(c.obs, ha.PhaseReady)
		if (lv.Hold != "") != c.hold {
			t.Errorf("%s: hold %q", c.name, lv.Hold)
		}
	}
}

// Bed V23 found it: the active node's peer is a standby, whose VRRP state is BACKUP. That is not "the peer stopped using the WAN" (a standby's view of an active peer): with the witness
// silent and the peer heard, the holder must keep the WAN.
func TestLeaseHook_RSW29_AHolderIsNotFencedBecauseItsPeerIsABackup(t *testing.T) {
	wl := &model.WitnessLease{Addr: netip.MustParseAddr("127.0.0.1"), Port: 1, OnUnreachable: "block"}
	h := NewLeaseHook(wl, "17", "secondary", wkey, func(string) {})
	h.Grace = 0
	h.Clock = func() time.Duration { return time.Hour }
	h.node.Tick(0)
	h.node.Tick(time.Hour) // the witness never answered
	for _, peerVRRP := range []string{"BACKUP", "FAULT", ""} {
		lv := h.Probe(ha.Obs{VRRP: "MASTER", HAPing: true, Peer: &ha.PeerState{VRRP: peerVRRP}}, ha.PhaseReady)
		if lv.Fence != "" {
			t.Errorf("peer VRRP %q: the holder with a silent witness and a heard peer is fenced: %q", peerVRRP, lv.Fence)
		}
	}
	// the same peer state on a STANDBY means the peer is not holding the WAN: it asks for the lease
	h2 := NewLeaseHook(wl, "17", "primary", wkey, func(string) {})
	h2.Clock = func() time.Duration { return time.Hour }
	h2.Probe(ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}, ha.PhaseReady)
	if h2.takeover {
		t.Error("with the witness unreachable a standby does not ask (it cannot): takeover stays false")
	}
}

// Bed V23 found it: after `ha failover` the old holder is in maintenance (VRRP FAULT) and holds the lease; its peer is not MASTER either. The old holder must give the lease back and
// not ask for it, or it keeps winning its own acquire and the standby is refused until something else changes.
func TestLeaseHook_RSW29_AMaintenanceNodeReleasesAndDoesNotAsk(t *testing.T) {
	primary, secondary, stopWitness, cancel, _ := hookPair(t)
	defer cancel()
	defer stopWitness()
	waitLease(t, "the primary's lease", func() bool {
		primary.Probe(ha.Obs{VRRP: "MASTER", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}, ha.PhaseReady)
		return primary.Epoch() != 0
	})
	// `ha failover` on the primary: maintenance on, keepalived FAULT; the secondary sees a peer that is not MASTER
	waitLease(t, "the primary's release in maintenance", func() bool {
		primary.Probe(ha.Obs{VRRP: "FAULT", HAPing: true, Maint: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}, ha.PhaseReady)
		return primary.Epoch() == 0
	})
	if primary.takeover {
		t.Error("a node in maintenance does not ask for the lease")
	}
	waitLease(t, "the standby takes the lease", func() bool {
		lv := secondary.Probe(ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "FAULT"}}, ha.PhaseReady)
		return lv.Hold == "" && secondary.Epoch() != 0
	})
}

// Bed V23 found it: after a takeback the old holder is in phase yield with keepalived already FAULT; its peer is not MASTER yet. The yielding node releases and does not ask again.
func TestLeaseHook_RSW29_AYieldingNodeReleasesAndDoesNotAskAgain(t *testing.T) {
	primary, secondary, stopWitness, cancel, _ := hookPair(t)
	defer cancel()
	defer stopWitness()
	waitLease(t, "the secondary holds the lease", func() bool {
		secondary.Probe(ha.Obs{VRRP: "MASTER", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}, ha.PhaseReady)
		return secondary.Epoch() != 0
	})
	// takeback: the secondary yields; keepalived is FAULT already, the primary (standby) is not MASTER yet
	waitLease(t, "the secondary's release while yielding", func() bool {
		secondary.Probe(ha.Obs{VRRP: "FAULT", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}, ha.PhaseYield)
		return secondary.Epoch() == 0
	})
	for i := 0; i < 8; i++ { // it keeps probing for a while: it must not take the lease again
		secondary.Probe(ha.Obs{VRRP: "FAULT", HAPing: true, Peer: &ha.PeerState{VRRP: "BACKUP"}}, ha.PhaseYield)
		time.Sleep(150 * time.Millisecond)
	}
	if secondary.Epoch() != 0 || secondary.takeover {
		t.Errorf("a yielding node must not ask for the lease again: epoch %d takeover %v", secondary.Epoch(), secondary.takeover)
	}
	waitLease(t, "the primary takes the lease", func() bool {
		lv := primary.Probe(ha.Obs{VRRP: "BACKUP", HAPing: true, Peer: &ha.PeerState{VRRP: "FAULT", Phase: ha.PhaseYield}}, ha.PhaseTakeback)
		return lv.Hold == "" && primary.Epoch() != 0
	})
}

// Bed V23 found it: the lease goes back to the witness only after the shared WAN device is gone, or the peer takes it while the old holder is still on the WAN.
func TestLeaseHook_RSW29_TheLeaseGoesBackOnlyAfterTheSharedDeviceIsGone(t *testing.T) {
	primary, _, stopWitness, cancel, _ := hookPair(t)
	defer cancel()
	defer stopWitness()
	waitLease(t, "the primary's lease", func() bool {
		primary.Probe(ha.Obs{VRRP: "MASTER", HAPing: true, WANPresent: true}, ha.PhaseReady)
		return primary.Epoch() != 0
	})
	// fenced, keepalived already FAULT, but wan0 is still there (the pivot waits for its rate limit)
	for i := 0; i < 8; i++ {
		primary.Probe(ha.Obs{VRRP: "FAULT", HAPing: true, WANPresent: true}, ha.PhaseFenced)
		time.Sleep(150 * time.Millisecond)
	}
	if primary.Epoch() == 0 {
		t.Fatal("the lease was released while the shared device was still up")
	}
	waitLease(t, "the release once the device is gone", func() bool {
		primary.Probe(ha.Obs{VRRP: "FAULT", HAPing: true, WANPresent: false}, ha.PhaseFenced)
		return primary.Epoch() == 0
	})
}
