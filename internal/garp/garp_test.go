// SPDX-License-Identifier: GPL-2.0-only

package garp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// R-NET-15: the frames are the two gratuitous ARP forms, broadcast, the address as sender and target.
func TestFrames_RNET15_RequestAndReplyForms(t *testing.T) {
	mac, _ := net.ParseMAC("02:dd:7a:00:11:99")
	f := Frames(mac, [4]byte{203, 0, 113, 2})
	for i, op := range []byte{1, 2} {
		b := f[i]
		if len(b) != 42 || b[0] != 0xff || b[12] != 0x08 || b[13] != 0x06 || b[21] != op {
			t.Fatalf("frame %d: % x", i, b)
		}
		if netip.AddrFrom4([4]byte(b[28:32])).String() != "203.0.113.2" || netip.AddrFrom4([4]byte(b[38:42])).String() != "203.0.113.2" {
			t.Errorf("frame %d: sender and target must both be the address: % x", i, b)
		}
	}
	if net.HardwareAddr(f[1][32:38]).String() != mac.String() || net.HardwareAddr(f[0][32:38]).String() != "00:00:00:00:00:00" {
		t.Error("the reply form carries the sender's MAC as target, the request form zero")
	}
}

// R-NET-15: three rounds, a second apart, every address each round; a failing address is reported once and does not stop the others; a cancelled context stops.
func TestAnnounce_RNET15_ThreeRoundsASecondApart(t *testing.T) {
	a, b := netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3")
	var sent []netip.Addr
	var slept []time.Duration
	send := func(dev string, x netip.Addr) error {
		sent = append(sent, x)
		if x == b {
			return errors.New("no")
		}
		return nil
	}
	sleep := func(_ context.Context, d time.Duration) bool { slept = append(slept, d); return true }
	errs := Announce(context.Background(), "wan0", []netip.Addr{a, b}, send, sleep)
	if len(sent) != 6 || len(slept) != 2 || slept[0] != time.Second {
		t.Errorf("sent %v, slept %v: want 3 rounds of 2, two 1 s gaps", sent, slept)
	}
	if len(errs) != 1 {
		t.Errorf("errors %v: want one, for %s", errs, b)
	}
	sent = nil
	Announce(context.Background(), "wan0", []netip.Addr{a}, send, func(context.Context, time.Duration) bool { return false })
	if len(sent) != 1 {
		t.Errorf("a cancelled wait stops after the first round: %v", sent)
	}
}

// R-NET-15: the carrier watch announces when the carrier is up at the start, again each time it comes back after going down, never while it stays up, and
// again when the target's addresses change; with no addresses it never announces.
func TestWatch_RNET15_AnnouncesAtCarrierUp(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.2")
	carrier := []bool{true, true, false, false, true, true, true}
	var mu = make(chan struct{}, 100)
	i := 0
	tgt := Target{Dev: "wan0", Addrs: []netip.Addr{a}}
	ctx, cancel := context.WithCancel(context.Background())
	readCarrier := func(string) bool {
		if i >= len(carrier) {
			cancel()
			return true
		}
		v := carrier[i]
		i++
		return v
	}
	Watch(ctx, func() Target { return tgt }, readCarrier, func(context.Context, Target) { mu <- struct{}{} }, time.Millisecond, time.Hour)
	time.Sleep(20 * time.Millisecond)
	if n := len(mu); n != 2 {
		t.Errorf("announced %d times, want 2 (up at the start, back after the drop)", n)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	Watch(ctx2, func() Target { return Target{Dev: "wan0"} }, func(string) bool { return true },
		func(context.Context, Target) { t.Error("announced with no addresses") }, time.Millisecond, time.Hour)
}
