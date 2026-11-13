// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/drift"
)

func (tg *testGuard) clockBlock(t *testing.T) map[string]any {
	t.Helper()
	c, _ := tg.status(t)["clock"].(map[string]any)
	return c
}

// pair builds the two guards of a pair with the standby's clock `skew` seconds ahead of the active node's. a is the primary, b the secondary; b reads a.
func skewedPair(t *testing.T, skew float64) (a, b *testGuard) {
	t.Helper()
	a = newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	b = newTestGuard(t, "secondary", func(c *Config) { c.Witness = "" })
	b.clock.set(a.clock.Now() + skew)
	a.setPaths(true, true)
	b.setPaths(true, true)
	a.sys.peer, b.sys.peer = b.guard, a.guard
	return a, b
}

// both ticks the two guards and moves both clocks one second.
func both(a, b *testGuard) {
	a.guard.Tick()
	b.guard.Tick()
	a.clock.Sleep(time.Second)
	b.clock.Sleep(time.Second)
}

// TestClockDrift_RHA34_SkewedPeerRaisesAndClears: through the signed channel, a peer 5 s ahead (inside the 10 s replay window, so every call still
// works) raises AL-HA-31 on both nodes with the right signs, with the log line and the status block; setting the clock right clears it with hysteresis.
func TestClockDrift_RHA34_SkewedPeerRaisesAndClears(t *testing.T) {
	a, b := skewedPair(t, 5)
	for i := 0; i < 6; i++ {
		both(a, b)
	}
	for _, c := range []struct {
		name string
		tg   *testGuard
		sign float64
	}{{"primary reads the standby ahead", a, +1}, {"standby reads the primary behind", b, -1}} {
		blk := c.tg.clockBlock(t)
		if blk == nil {
			t.Fatalf("%s: no clock block in the status", c.name)
		}
		off, _ := blk["offset"].(float64)
		if math.Abs(off-c.sign*5) > 1.0 { // one second of timestamp resolution: 0.5 s each way
			t.Errorf("%s: offset %.3f, want about %+.0f", c.name, off, c.sign*5)
		}
		al, _ := json.Marshal(blk["alarms"])
		if !strings.Contains(string(al), `"id":"AL-HA-31","subject":"channel"`) {
			t.Errorf("%s: alarms %s", c.name, al)
		}
		if !strings.Contains(c.tg.sys.logged(), "alarm AL-HA-31 raised: the peer's clock is") {
			t.Errorf("%s: no raise line: %s", c.name, c.tg.sys.logged())
		}
		if blk["raise_at"] != float64(2) || blk["clear_below"] != float64(1) {
			t.Errorf("%s: thresholds %v %v", c.name, blk["raise_at"], blk["clear_below"])
		}
	}
	// the clocks are set right: it clears, and not before the smoothed offset is under ClearBelow
	b.clock.set(a.clock.Now())
	for i := 0; i < 12 && strings.Contains(a.sys.logged(), "raised") && !strings.Contains(a.sys.logged(), "cleared"); i++ {
		both(a, b)
	}
	if !strings.Contains(a.sys.logged(), "alarm AL-HA-31 cleared: the peer's clock agrees") {
		t.Fatalf("no clear line after the clock was set right: %s", a.sys.logged())
	}
	al, _ := json.Marshal(a.clockBlock(t)["alarms"])
	if string(al) != "[]" {
		t.Fatalf("alarm still listed after the clear: %s", al)
	}
	if n := strings.Count(a.sys.logged(), "AL-HA-31 raised"); n != 1 {
		t.Fatalf("the alarm was raised %d times, want 1 (hysteresis)", n)
	}
}

// TestClockDrift_RHA34_InStepPairRaisesNothing: a pair whose clocks differ by a fraction of a second, over many ticks, is never alarmed and shows its offset.
func TestClockDrift_RHA34_InStepPairRaisesNothing(t *testing.T) {
	for _, skew := range []float64{0, 0.4, -0.7, 1.2} {
		a, b := skewedPair(t, skew)
		for i := 0; i < 20; i++ {
			both(a, b)
		}
		blk := a.clockBlock(t)
		if blk == nil {
			t.Fatalf("skew %v: no clock block", skew)
		}
		if al, _ := json.Marshal(blk["alarms"]); string(al) != "[]" {
			t.Errorf("skew %v: alarms %s", skew, al)
		}
		if strings.Contains(a.sys.logged()+b.sys.logged(), "AL-HA-31") {
			t.Errorf("skew %v: logged an alarm: %s", skew, a.sys.logged())
		}
	}
}

// TestClockDrift_RHA34_BeyondTheReplayWindowTheChannelFailsAsBefore: at 12 s the peer refuses the signed request (R-HA-33 channel rules are unchanged), so
// there is no reading and no alarm from the channel; the link-local paths still measure (TestPath_RHA34_...). Nothing about the refusal changes.
func TestClockDrift_RHA34_BeyondTheReplayWindowTheChannelFailsAsBefore(t *testing.T) {
	a, b := skewedPair(t, 12)
	for i := 0; i < 5; i++ {
		both(a, b)
	}
	if blk := a.clockBlock(t); blk != nil {
		t.Fatalf("a refused channel gave a reading: %v", blk)
	}
	if peer, _ := a.status(t)["peer"].(map[string]any); peer["state"] != nil {
		t.Fatalf("the peer's state came through a refused call: %v", peer)
	}
}

// TestClockDrift_RHA34_LinkLocalSourcesAreReportedPerPath: a link-local path's reading goes in the status under ll:<iface> and raises on its own; the
// ll_paths object carries the offset only while a frame was read.
func TestClockDrift_RHA34_LinkLocalSourcesAreReportedPerPath(t *testing.T) {
	tg := newTestGuard(t, "primary", func(c *Config) { c.Witness = "" })
	tg.setPaths(true, true)
	view := func(off float64, raised bool) []LLState {
		return []LLState{{Iface: "ens20", Up: true, Drift: drift3(off, raised)}}
	}
	tg.guard.LLProbe = func() []LLState { return view(0, false) }
	tg.tick()
	if blk := tg.clockBlock(t); blk == nil || len(blk["sources"].([]any)) != 1 {
		t.Fatalf("clock block: %v", blk)
	}
	tg.guard.LLProbe = func() []LLState { return view(4, true) }
	tg.tick()
	if al, _ := json.Marshal(tg.clockBlock(t)["alarms"]); !strings.Contains(string(al), `"subject":"ll:ens20"`) {
		t.Fatalf("alarms %s", al)
	}
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-31 raised: the peer's clock is +4.0 s from this node's (ll:ens20)") {
		t.Fatalf("log: %s", tg.sys.logged())
	}
	tg.guard.LLProbe = func() []LLState { return []LLState{{Iface: "ens20", Up: true}} }
	tg.tick()
	if !strings.Contains(tg.sys.logged(), "alarm AL-HA-31 cleared") {
		t.Fatalf("a path with no reading must not hold the alarm: %s", tg.sys.logged())
	}
}

// TestClockDrift_RHA34_DoesNotTouchTheMachine: the drift alarm is read by nothing in the state machine: a skewed pair holds the same phase as an in-step one.
func TestClockDrift_RHA34_DoesNotTouchTheMachine(t *testing.T) {
	phase := func(skew float64) string {
		a, b := skewedPair(t, skew)
		for i := 0; i < 8; i++ {
			both(a, b)
		}
		s, _ := a.status(t)["phase"].(string)
		return s
	}
	if p0, p5 := phase(0), phase(5); p0 != p5 {
		t.Fatalf("phase %q in step, %q skewed: the drift alarm must not steer the machine", p0, p5)
	}
}

func drift3(off float64, raised bool) drift.View {
	return drift.View{Fresh: true, Offset: off, Last: off, Samples: 5, Raised: raised}
}
