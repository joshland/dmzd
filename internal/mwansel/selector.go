// SPDX-License-Identifier: GPL-2.0-only

// Package mwansel is the multi-WAN selector (docs/spec/multiwan.md section 3, Q-RT-3): it checks every member, keeps each member's state, and writes
// the active set into the mwan_pick chain. It runs in dmzd serve beside the other followers of the configuration.
package mwansel

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"git.ashbyte.com/Firewallers/dmzd/internal/wanmon"
)

// Target is one member as the selector checks it.
type Target struct {
	mwan.Member
	Index int
	Table int
	Check mwan.Check
	Gw    *netip.Addr // a static member's gateway; nil: read it from the member's table
	Addr  string      // a static member's address, pinned in mwan_own while it is up; "" with DHCP
}

// Chains is what the selector writes (R-MWAN-7): the rule of mwan_pick and the rules of mwan_own, the pins of the static members that count as up.
type Chains struct {
	Pick string
	Own  []string
}

// Script is both chains in one nft transaction.
func (c Chains) Script() string {
	var b strings.Builder
	b.WriteString("flush chain inet dmz mwan_own\n")
	for _, r := range c.Own {
		b.WriteString("add rule inet dmz mwan_own " + r + "\n")
	}
	b.WriteString("flush chain inet dmz mwan_pick\nadd rule inet dmz mwan_pick " + c.Pick + "\n")
	return b.String()
}

// Targets are the members of a model; nil without uplinks.
func Targets(m *model.Model) []Target {
	if m == nil {
		return nil
	}
	var out []Target
	for _, x := range m.Members() {
		t := Target{Member: mwan.Member{Name: x.Name, Tier: x.Tier, Mark: x.Mark()}, Index: x.Index, Table: x.Table(), Check: x.Check, Gw: x.Gw}
		if x.Addr != nil {
			t.Addr = x.Addr.Addr.String()
		}
		out = append(out, t)
	}
	return out
}

// Env is what the selector does to the system; the real one is OS.
type Env interface {
	Now() time.Time
	Carrier(dev string) bool
	Probe(dev string, mark uint32, dst netip.Addr, seq uint16, timeout time.Duration) (bool, time.Duration)
	Gateway(table int) (netip.Addr, bool)
	LeaseDNS(dev string) []netip.Addr
	ReadChains(ctx context.Context) (pick, own []uint32, err error) // the marks the live mwan_pick and mwan_own set
	WriteChains(ctx context.Context, c Chains) error                // both chains, one transaction
	ForgetMark(ctx context.Context, mark uint32) error              // delete the conntrack entries that carry mark
	Reconfigure(dev string) error                                   // have networkd configure dev again (its routes, its lease)
	Logf(format string, args ...any)                                // one journal line
}

// RouteLostAfter and RouteRetry (R-MWAN-6): a member with carrier whose table has had no default route for RouteLostAfter (the kernel deletes a link's
// routes when it goes down, a driver reset or `ip link set down`, and networkd, which keeps the member's configuration through a carrier loss, does
// not put them back) is configured again by networkd, at most once per RouteRetry. A DHCP lease that is still being acquired is well inside the wait.
const (
	RouteLostAfter = 10 * time.Second
	RouteRetry     = time.Minute
)

// Status is one member as `dmzctl status uplinks` shows it (multiwan.md section 4).
type Status struct {
	Name   string        `json:"name"`
	Index  int           `json:"index"` // 0 is the WAN
	Tier   int           `json:"tier"`
	State  mwan.State    `json:"state"`
	Active bool          `json:"active"`
	RTT    time.Duration `json:"rtt"`
	Loss   float64       `json:"loss"` // of the last 20 rounds
	Since  time.Time     `json:"since"`
}

// Selector holds the members' trackers and the active set.
type Selector struct {
	env      Env
	decide   sync.Mutex // one Decide or Verify at a time: the members' rounds run in parallel
	mu       sync.Mutex
	targets  []Target
	trackers []*mwan.Tracker
	rtt      []time.Duration
	hist     [][]bool
	active   []mwan.Member
	own      []uint32    // the marks pinned in mwan_own, sorted
	written  bool        // the chains have been written once
	noRoute  []time.Time // since when member i has had carrier and no route in its table (zero: it has one, or no carrier)
	fixed    []time.Time // when member i was last configured again
	switches int
	seq      uint16
}

// New is a selector over env.
func New(env Env) *Selector { return &Selector{env: env} }

// SetTargets replaces the members when they changed (a new configuration): every tracker starts again.
func (s *Selector) SetTargets(ts []Target) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fmt.Sprint(ts) == fmt.Sprint(s.targets) {
		return false
	}
	now := s.env.Now()
	s.targets, s.trackers, s.rtt, s.hist, s.active, s.own, s.written = ts, make([]*mwan.Tracker, len(ts)), make([]time.Duration, len(ts)), make([][]bool, len(ts)), nil, nil, false
	s.noRoute, s.fixed = make([]time.Time, len(ts)), make([]time.Time, len(ts))
	for i, t := range ts {
		s.trackers[i] = mwan.NewTracker(t.Check, now)
	}
	return true
}

// addrs are a member's targets resolved now: its gateway, its lease's DNS servers, the public addresses, the literal ones (R-MWAN-2).
func (s *Selector) addrs(t Target) []netip.Addr {
	var out []netip.Addr
	for _, c := range t.Check.Targets {
		switch c {
		case wanmon.Gateway:
			if t.Gw != nil {
				out = append(out, *t.Gw)
			} else if g, ok := s.env.Gateway(t.Table); ok {
				out = append(out, g)
			}
		case wanmon.DHCPDNS:
			out = append(out, s.env.LeaseDNS(t.Name)...)
		case wanmon.Public:
			for _, p := range wanmon.PublicAddrs {
				out = append(out, netip.MustParseAddr(p))
			}
		default:
			if a, err := netip.ParseAddr(c); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// Round checks member i once: every target at once, answered when any one answers within the interval (at most a second).
func (s *Selector) Round(i int) {
	s.mu.Lock()
	if i >= len(s.targets) {
		s.mu.Unlock()
		return
	}
	t := s.targets[i]
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	carrier := s.env.Carrier(t.Name)
	answered, best := false, time.Duration(0)
	if carrier {
		timeout := min(t.Check.Interval, time.Second)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, a := range s.addrs(t) {
			wg.Add(1)
			go func(a netip.Addr) {
				defer wg.Done()
				ok, rtt := s.env.Probe(t.Name, t.Mark, a, seq, timeout)
				mu.Lock()
				if ok && (!answered || rtt < best) {
					answered, best = true, rtt
				}
				mu.Unlock()
			}(a)
		}
		wg.Wait()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= len(s.targets) || s.targets[i].Name != t.Name {
		return // the members changed meanwhile
	}
	now := s.env.Now()
	s.trackers[i].Observe(now, answered, carrier)
	if _, routed := s.env.Gateway(t.Table); !carrier || routed {
		s.noRoute[i] = time.Time{}
	} else if s.noRoute[i].IsZero() {
		s.noRoute[i] = now
	} else if now.Sub(s.noRoute[i]) >= RouteLostAfter && now.Sub(s.fixed[i]) >= RouteRetry {
		s.fixed[i] = now
		s.env.Logf("mwan: %s has carrier but no route in table %d for %s: networkctl reconfigure %s", t.Name, t.Table, now.Sub(s.noRoute[i]).Round(time.Second), t.Name)
		go func() {
			if err := s.env.Reconfigure(t.Name); err != nil {
				s.env.Logf("mwan: networkctl reconfigure %s: %v", t.Name, err)
			}
		}()
	}
	if answered {
		s.rtt[i] = best
	}
	s.hist[i] = append(s.hist[i], answered)
	if len(s.hist[i]) > 20 {
		s.hist[i] = s.hist[i][1:]
	}
}

// Decide computes the active set and the pins and, when either differs from what was written, writes both (R-MWAN-7): one transaction; a change of the
// active set gets a journal line with the members before and after and why, and the conntrack entries of each member that went down are deleted so their
// clients reconnect through the new choice.
func (s *Selector) Decide(ctx context.Context) {
	s.decide.Lock()
	defer s.decide.Unlock()
	s.mu.Lock()
	ms := make([]mwan.Member, len(s.targets))
	up := make([]bool, len(s.targets))
	var downs []string
	var downMarks []uint32
	for i, t := range s.targets {
		st, _ := s.trackers[i].State()
		ms[i], up[i] = t.Member, mwan.Counts(st, t.Index)
		if st == mwan.Down {
			downs = append(downs, t.Name)
		}
	}
	next := mwan.Choose(ms, up)
	c := s.chains(next, up)
	nextOwn := ownMarks(s.targets, up)
	before := s.active
	changed := names(next) != names(before)
	if changed {
		for _, b := range before {
			if !contains(next, b) {
				for i, t := range s.targets {
					if t.Name == b.Name && !up[i] {
						downMarks = append(downMarks, b.Mark)
					}
				}
			}
		}
	}
	pins := fmt.Sprint(nextOwn) != fmt.Sprint(s.own) || !s.written
	s.mu.Unlock()
	if !changed && !pins {
		return
	}
	if err := s.env.WriteChains(ctx, c); err != nil {
		s.env.Logf("mwan: the pick %s could not be written: %v", names(next), err)
		return
	}
	if changed {
		why := "every member up"
		if len(downs) > 0 {
			why = "down: " + strings.Join(downs, ", ")
		}
		from := names(before)
		if from == "" {
			from = "(start)"
		}
		s.env.Logf("mwan: new connections leave by %s (was %s; %s)", names(next), from, why)
		for _, mk := range downMarks {
			if err := s.env.ForgetMark(ctx, mk); err != nil {
				s.env.Logf("mwan: the connections of mark 0x%x could not be deleted: %v", mk, err)
			}
		}
	}
	s.mu.Lock()
	if changed && len(before) > 0 {
		s.switches++
	}
	s.active, s.own, s.written = next, nextOwn, true
	s.mu.Unlock()
}

// chains are the rules for an active set and the members' up states (s.mu held).
func (s *Selector) chains(active []mwan.Member, up []bool) Chains {
	c := Chains{Pick: mwan.PickRule(active, "selector")}
	for i, t := range s.targets {
		if t.Addr != "" && up[i] {
			c.Own = append(c.Own, mwan.OwnRule(t.Name, t.Addr, t.Mark))
		}
	}
	return c
}

// ownMarks are the marks mwan_own pins: the static members that count as up, sorted.
func ownMarks(ts []Target, up []bool) []uint32 {
	var out []uint32
	for i, t := range ts {
		if t.Addr != "" && up[i] {
			out = append(out, t.Mark)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Verify reads the live mwan_pick and mwan_own and writes them again when they differ: an apply, a rollback or a restart of nftables.service loads the
// rendered chains (R-MWAN-7).
func (s *Selector) Verify(ctx context.Context) {
	s.decide.Lock()
	defer s.decide.Unlock()
	s.mu.Lock()
	if !s.written {
		s.mu.Unlock()
		return
	}
	active := append([]mwan.Member(nil), s.active...)
	own := append([]uint32(nil), s.own...)
	up := make([]bool, len(s.targets))
	for i, t := range s.targets {
		st, _ := s.trackers[i].State()
		up[i] = mwan.Counts(st, t.Index)
	}
	c := s.chains(active, up)
	s.mu.Unlock()
	livePick, liveOwn, err := s.env.ReadChains(ctx)
	if err != nil {
		return // no ruleset yet, or not this one: the next round tries again
	}
	want := make([]uint32, len(active))
	for i, a := range active {
		want[i] = a.Mark
	}
	sorted := func(v []uint32) string {
		v = append([]uint32(nil), v...)
		sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
		return fmt.Sprint(v)
	}
	if sorted(livePick) == sorted(want) && sorted(liveOwn) == sorted(own) {
		return
	}
	if err := s.env.WriteChains(ctx, c); err == nil {
		s.env.Logf("mwan: the loaded ruleset had reset the pick; new connections leave by %s again", names(active))
	}
}

// Status is a snapshot for the status command and the metrics (multiwan.md section 4).
func (s *Selector) Status() ([]Status, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, len(s.targets))
	for i, t := range s.targets {
		st, since := s.trackers[i].State()
		lost := 0
		for _, ok := range s.hist[i] {
			if !ok {
				lost++
			}
		}
		loss := 0.0
		if n := len(s.hist[i]); n > 0 {
			loss = float64(lost) / float64(n)
		}
		out[i] = Status{Name: t.Name, Index: t.Index, Tier: t.Tier, State: st, Active: contains(s.active, t.Member), RTT: s.rtt[i], Loss: loss, Since: since}
	}
	return out, s.switches
}

// Run checks each member at its interval, decides after every round and verifies the live pick every verifyEvery; get is read every reload for the
// members (nil or empty: nothing to do).
func (s *Selector) Run(ctx context.Context, get func() []Target, reload, verifyEvery time.Duration) {
	var stop context.CancelFunc = func() {}
	start := func(ts []Target) {
		stop()
		var mctx context.Context
		mctx, stop = context.WithCancel(ctx)
		for i, t := range ts {
			go func(i int, every time.Duration) {
				tick := time.NewTicker(every)
				defer tick.Stop()
				for {
					s.Round(i)
					s.Decide(mctx)
					select {
					case <-mctx.Done():
						return
					case <-tick.C:
					}
				}
			}(i, t.Check.Interval)
		}
	}
	if ts := get(); s.SetTargets(ts) {
		start(ts)
	}
	rt, vt := time.NewTicker(reload), time.NewTicker(verifyEvery)
	defer rt.Stop()
	defer vt.Stop()
	for {
		select {
		case <-ctx.Done():
			stop()
			return
		case <-rt.C:
			if ts := get(); s.SetTargets(ts) {
				start(ts)
			}
		case <-vt.C:
			s.Verify(ctx)
		}
	}
}

func names(ms []mwan.Member) string {
	n := make([]string, len(ms))
	for i, m := range ms {
		n[i] = m.Name
	}
	return strings.Join(n, ", ")
}

func contains(ms []mwan.Member, x mwan.Member) bool {
	for _, m := range ms {
		if m.Name == x.Name {
			return true
		}
	}
	return false
}

var (
	pickMark = regexp.MustCompile(`0x[0-9a-f]+`)
	pickSeed = regexp.MustCompile(`seed 0x[0-9a-f]+`)
)

// PickMarks reads the marks out of `nft list chain inet dmz mwan_pick` or `mwan_own` (nft writes them as 0x00000101).
func PickMarks(listing string) []uint32 {
	var out []uint32
	for _, line := range strings.Split(listing, "\n") {
		if !strings.Contains(line, "ct mark set") {
			continue
		}
		rule := pickSeed.ReplaceAllString(line[strings.Index(line, "ct mark set"):], "")
		if i := strings.Index(rule, " comment "); i >= 0 {
			rule = rule[:i]
		}
		for _, h := range pickMark.FindAllString(rule, -1) {
			if v, err := strconv.ParseUint(h[2:], 16, 32); err == nil {
				out = append(out, uint32(v))
			}
		}
	}
	return out
}
