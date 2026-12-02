// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"strings"
	"testing"
	"time"
)

// R-HA-42 (contract ha-lease 9.5): the death knell on a link-local path.

func byePair(pin string) (*Path, *Path, *clock) {
	c := newClock()
	rx := NewPath(Config{Key: key, Node: "a", Pair: "51", Iface: "ha0", Boot: 1, Pin: pin, Now: c.Now})
	tx := NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: 2, Pub: "KEY-B", Now: c.Now})
	return rx, tx, c
}

type fakeSend struct{ sent [][]byte }

func (f *fakeSend) Send(_ string, b []byte) error              { f.sent = append(f.sent, b); return nil }
func (f *fakeSend) Recv(time.Duration) ([]byte, string, error) { return nil, "", ErrTimeout }
func (f *fakeSend) Close() error                               { return nil }

func TestBye_RHA42_AcceptedOnlyFromTheLastBootOfAPinnedPeer(t *testing.T) {
	heard := func(rx, tx *Path) {
		rx.Handle(tx.Hello(), "fe80::2")
		rx.Handle(tx.Heartbeat(), "fe80::2")
	}
	cases := []struct {
		name  string
		pin   string
		setup func(rx, tx *Path)
		boot  uint64 // the boot the knell comes from (0: tx's own)
		want  bool
	}{
		{"pinned peer that was heard", "KEY-B", heard, 0, true},
		{"unpinned path: ignored", "", heard, 0, false},
		{"peer never heard: ignored", "KEY-B", func(rx, tx *Path) {}, 0, false},
		{"a knell of another boot: ignored and counted", "KEY-B", heard, 99, false},
	}
	for _, c := range cases {
		rx, tx, _ := byePair(c.pin)
		c.setup(rx, tx)
		src := tx
		if c.boot != 0 {
			src = NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: c.boot, Now: rx.cfg.Now})
		}
		tr, got := &fakeSend{}, false
		_ = src.SendBye(tr, "active", 7, "stop")
		for _, b := range tr.sent {
			if ok, _ := rx.Handle(b, "fe80::2"); ok {
				got = true
			}
		}
		_, held := rx.PeerBye()
		if got != c.want || held != c.want {
			t.Errorf("%s: accepted %v held %v, want %v", c.name, got, held, c.want)
		}
	}
}

func TestBye_RHA42_ThreeFramesAndTheFieldsAreSigned(t *testing.T) {
	_, tx, _ := byePair("")
	tr := &fakeSend{}
	start := time.Now()
	if err := tx.SendBye(tr, "active", 7, "restart"); err != nil {
		t.Fatal(err)
	}
	if len(tr.sent) != 3 || time.Since(start) < 2*ByeGap {
		t.Fatalf("%d frames in %v: three, 100 ms apart", len(tr.sent), time.Since(start))
	}
	f, err := Decode(key, tr.sent[0])
	if err != nil || f.Kind != KindBye || f.Role != "active" || f.Epoch != 7 || f.Why != "restart" {
		t.Fatalf("%+v %v", f, err)
	}
	forged := []byte(strings.Replace(string(tr.sent[0]), `"role":"active"`, `"role":"standby"`, 1))
	if _, err := Decode(key, forged); err == nil {
		t.Error("a changed role must break the MAC")
	}
	// the heartbeat and the hello bytes carry none of the new fields
	if hb := string(tx.Heartbeat()); strings.Contains(hb, "role") || strings.Contains(hb, "why") || strings.Contains(hb, "epoch") {
		t.Errorf("a heartbeat stays what it was: %s", hb)
	}
}

func TestBye_RHA42_TheSameBootIsIgnoredAfterItAndANewBootClearsIt(t *testing.T) {
	rx, tx, c := byePair("KEY-B")
	rx.Handle(tx.Hello(), "fe80::2")
	rx.Handle(tx.Heartbeat(), "fe80::2")
	tr := &fakeSend{}
	_ = tx.SendBye(tr, "active", 0, "stop")
	for _, b := range tr.sent {
		rx.Handle(b, "fe80::2")
	}
	seen := rx.Verdict().LastSeen
	c.add(time.Second)
	rx.Handle(tx.Heartbeat(), "fe80::2") // the sender is still shutting down
	if !rx.Verdict().LastSeen.Equal(seen) {
		t.Error("a heartbeat of the same boot after the knell must not count")
	}
	if _, ok := rx.PeerBye(); !ok {
		t.Error("the knell holds")
	}
	nb := NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "ha0", Boot: 3, Pub: "KEY-B", Now: c.Now})
	c.add(time.Second)
	rx.Handle(nb.Hello(), "fe80::2")
	rx.Handle(nb.Heartbeat(), "fe80::2")
	if _, ok := rx.PeerBye(); ok || !rx.Verdict().Up {
		t.Errorf("a frame of a new boot clears the knell: up %v", rx.Verdict().Up)
	}
}
