// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"strings"
	"testing"
	"time"
)

// skewedClock returns a clock that runs d ahead of c.
func skewedClock(c *clock, d time.Duration) func() time.Time {
	return func() time.Time { return c.Now().Add(d) }
}

func skewedPeer(c *clock, d time.Duration) *Path {
	return NewPath(Config{Key: key, Node: "b", Pair: "51", Iface: "eth1", Now: skewedClock(c, d), Boot: 9})
}

// TestPath_RHA34_FramesMeasureThePeersClock: heartbeats of a peer whose clock is 4 s off (inside the replay window, so they are accepted) raise the
// drift error on the receiving path; an in-step peer never does; the reading is signed (positive: the peer is ahead).
func TestPath_RHA34_FramesMeasureThePeersClock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		skew   time.Duration
		raised bool
		sign   float64
	}{
		{"in step", 0, false, 0},
		{"a fraction of a second", 400 * time.Millisecond, false, 0},
		{"peer 4 s ahead", 4 * time.Second, true, +1},
		{"peer 4 s behind", -4 * time.Second, true, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClock()
			rx := mk(c, "a", 1)
			tx := skewedPeer(c, tc.skew)
			for i := 0; i < 8; i++ {
				c.add(1100 * time.Millisecond) // not a whole second: the timestamp truncates at every phase
				if ok, _ := rx.Handle(tx.Heartbeat(), "fe80::2"); !ok {
					t.Fatalf("frame %d refused", i)
				}
			}
			v := rx.Drift()
			if !v.Fresh || v.Raised != tc.raised {
				t.Fatalf("view %+v, want raised %v", v, tc.raised)
			}
			if tc.sign != 0 && v.Offset*tc.sign < 3 {
				t.Fatalf("offset %.2f, want about %+.0f", v.Offset, tc.sign*4)
			}
		})
	}
}

// TestPath_RHA34_PeerBeyondTheReplayWindowIsStillMeasured: at 15 s the frames are dropped as stale exactly as before (the replay and boot rules are
// unchanged: no peer address, no heartbeat, not up), but their authenticated timestamps still raise the error, so the operator is told the cause.
func TestPath_RHA34_PeerBeyondTheReplayWindowIsStillMeasured(t *testing.T) {
	c := newClock()
	rx := mk(c, "a", 1)
	tx := skewedPeer(c, 15*time.Second)
	for i := 0; i < 5; i++ {
		c.add(time.Second)
		if ok, _ := rx.Handle(tx.Heartbeat(), "fe80::2"); ok {
			t.Fatal("a frame 15 s off was accepted")
		}
	}
	v := rx.Verdict()
	if v.Up || v.PeerLL != "" || !strings.Contains(v.Reason, "stale timestamp") {
		t.Fatalf("the replay window changed: %+v", v)
	}
	if d := rx.Drift(); !d.Raised || d.Offset < 14 {
		t.Fatalf("drift %+v, want raised near +15", d)
	}
}

// TestPath_RHA34_ReplayedFramesAreNoReading: a captured frame sent again (same boot, an old sequence) adds no sample, accepted or stale, so a replay
// cannot move the reading or raise the error; the replay rules still drop it.
func TestPath_RHA34_ReplayedFramesAreNoReading(t *testing.T) {
	c := newClock()
	rx := mk(c, "a", 1)
	tx := mk(c, "b", 5)
	var captured [][]byte
	for i := 0; i < 5; i++ {
		c.add(time.Second)
		f := tx.Heartbeat()
		captured = append(captured, f)
		rx.Handle(f, "fe80::2")
	}
	before := rx.Drift()
	for _, delay := range []time.Duration{2 * time.Second, 40 * time.Second} { // inside the window (replayed sequence), then stale
		c.add(delay)
		for _, f := range captured {
			if ok, _ := rx.Handle(f, "fe80::2"); ok {
				t.Fatal("a replay was accepted")
			}
		}
	}
	after := rx.Drift()
	if after.Samples != before.Samples || after.Raised {
		t.Fatalf("replays counted: before %+v, after %+v", before, after)
	}
}

// TestPath_RHA34_NoReadingBeforeAFrame: a path that never heard a frame has no reading.
func TestPath_RHA34_NoReadingBeforeAFrame(t *testing.T) {
	if v := mk(newClock(), "a", 1).Drift(); v.Fresh || v.Raised {
		t.Fatalf("%+v", v)
	}
}
