// SPDX-License-Identifier: GPL-2.0-only

package mwansel

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
)

// fake is an Env: answers per device, a clock, and a log of what was written.
type fake struct {
	mu      sync.Mutex
	now     time.Time
	answers map[string]bool
	carrier map[string]bool
	pick    []uint32
	writes  []string
	forgot  []uint32
	logs    []string
}

func (f *fake) Now() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
func (f *fake) Carrier(dev string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.carrier[dev]
	return !ok || c
}
func (f *fake) Probe(dev string, _ uint32, _ netip.Addr, _ uint16, _ time.Duration) (bool, time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.answers[dev], 3 * time.Millisecond
}
func (f *fake) Gateway(table int) (netip.Addr, bool) { return netip.MustParseAddr("192.0.2.1"), true }
func (f *fake) LeaseDNS(string) []netip.Addr         { return nil }
func (f *fake) ReadPick(context.Context) ([]uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint32(nil), f.pick...), nil
}
func (f *fake) WritePick(_ context.Context, rule string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, rule)
	f.pick = PickMarks(rule)
	return nil
}
func (f *fake) ForgetMark(_ context.Context, m uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, m)
	return nil
}
func (f *fake) Logf(format string, a ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf(format, a...))
}

func targets() []Target {
	c := mwan.Check{Targets: []string{"gateway"}, Interval: time.Second, DownAfter: 3 * time.Second, UpAfter: 10 * time.Second}
	gw := netip.MustParseAddr("203.0.113.1")
	return []Target{
		{Member: mwan.Member{Name: "wan0", Tier: 1, Mark: 0x100}, Index: 0, Table: 200, Check: c, Gw: &gw},
		{Member: mwan.Member{Name: "wan1", Tier: 2, Mark: 0x101}, Index: 1, Table: 201, Check: c},
	}
}

// step runs one second: a round of every member, then the decision.
func step(f *fake, s *Selector) {
	f.mu.Lock()
	f.now = f.now.Add(time.Second)
	f.mu.Unlock()
	for i := range 2 {
		s.Round(i)
	}
	s.Decide(context.Background())
}

// TestSelector_RMWAN7_FailoverAndBack: the WAN answers, so it is picked; it falls silent, and after down_after new connections leave by the uplink,
// the WAN's connections are deleted and one journal line says why; it answers again, and after up_after the pick returns to it.
func TestSelector_RMWAN7_FailoverAndBack(t *testing.T) {
	f := &fake{now: time.Unix(0, 0), answers: map[string]bool{"wan0": true, "wan1": true}}
	s := New(f)
	s.SetTargets(targets())
	step(f, s)
	if len(f.writes) != 1 || f.writes[0] != `ct mark set 0x100 comment "uplink pick: wan0 (selector)"` {
		t.Fatalf("first pick: %q", f.writes)
	}
	f.answers["wan0"] = false
	for range 3 {
		step(f, s)
	}
	if len(f.writes) != 1 {
		t.Fatalf("moved before down_after: %q", f.writes)
	}
	step(f, s)
	if len(f.writes) != 2 || !strings.HasPrefix(f.writes[1], "ct mark set 0x101 ") || fmt.Sprint(f.forgot) != "[256]" {
		t.Fatalf("failover: writes %q forgot %v", f.writes, f.forgot)
	}
	if last := f.logs[len(f.logs)-1]; last != "mwan: new connections leave by wan1 (was wan0; down: wan0)" {
		t.Errorf("journal line %q", last)
	}
	f.answers["wan0"] = true
	for range 10 {
		step(f, s)
	}
	if len(f.writes) != 2 {
		t.Fatalf("back before up_after: %q", f.writes)
	}
	step(f, s)
	if len(f.writes) != 3 || !strings.HasPrefix(f.writes[2], "ct mark set 0x100 ") || len(f.forgot) != 1 {
		t.Fatalf("failback: writes %q forgot %v (the uplink was up: its connections stay)", f.writes, f.forgot)
	}
	st, switches := s.Status()
	if switches != 2 || !st[0].Active || st[1].Active || st[0].State != mwan.Up {
		t.Errorf("status %+v switches %d", st, switches)
	}
}

// TestSelector_RMWAN7_VerifyRewritesAReset: a ruleset load puts the rendered pick back; Verify writes the selector's choice again, and leaves an
// unchanged pick alone.
func TestSelector_RMWAN7_VerifyRewritesAReset(t *testing.T) {
	f := &fake{now: time.Unix(0, 0), answers: map[string]bool{"wan0": false, "wan1": true}, carrier: map[string]bool{"wan0": false}}
	s := New(f)
	s.SetTargets(targets())
	step(f, s)
	if len(f.writes) != 1 || !strings.HasPrefix(f.writes[0], "ct mark set 0x101 ") {
		t.Fatalf("no carrier on the wan: %q", f.writes)
	}
	s.Verify(context.Background())
	if len(f.writes) != 1 {
		t.Fatalf("rewrote an unchanged pick: %q", f.writes)
	}
	f.pick = []uint32{0x100} // an apply loaded the rendered choice
	s.Verify(context.Background())
	if len(f.writes) != 2 || !strings.HasPrefix(f.writes[1], "ct mark set 0x101 ") {
		t.Fatalf("not rewritten: %q", f.writes)
	}
}

// TestPickMarks_RMWAN7 reads the marks as nft lists them, ignoring a hash seed and the comment.
func TestPickMarks_RMWAN7(t *testing.T) {
	listing := "table inet dmz {\n\tchain mwan_pick {\n\t\tct mark set jhash ip saddr mod 2 seed 0xdeadbeef map { 0 : 0x00000101, 1 : 0x00000102 } comment \"uplink pick: 0x999\"\n\t}\n}\n"
	if got := fmt.Sprint(PickMarks(listing)); got != "[257 258]" {
		t.Errorf("got %s", got)
	}
	if got := fmt.Sprint(PickMarks("\t\tct mark set 0x00000100 comment \"x\"\n")); got != "[256]" {
		t.Errorf("got %s", got)
	}
}
