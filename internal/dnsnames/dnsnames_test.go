// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
)

var zt = &leasezones.Table{Version: 1, Zones: []leasezones.Zone{
	{Zone: "office", Domain: "office.example.net", Register: true, Networks: []string{"192.168.17.0/24"}},
	{Zone: "guest", Domain: "guest.example.net", Register: false, Networks: []string{"192.168.88.0/24"}},
}, Fixed: []string{"nas.office.example.net."}}

var t0 = time.Unix(1_700_000_000, 0)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

type fakeKea struct {
	leases   []leasezones.Lease
	err      error
	assigned int
	ha       string
	reads    int
	counts   int
}

func (k *fakeKea) Leases(context.Context) ([]leasezones.Lease, error) {
	k.reads++
	return k.leases, k.err
}
func (k *fakeKea) Assigned(context.Context) (int, error)   { k.counts++; return k.assigned, k.err }
func (k *fakeKea) HAState(context.Context) (string, error) { return k.ha, nil }

type fakeReload struct {
	calls int
	fail  bool
}

func (r *fakeReload) Reload(context.Context) error {
	r.calls++
	if r.fail {
		return errors.New("error: console down")
	}
	return nil
}

type rig struct {
	e   *Engine
	clk *fakeClock
	kea *fakeKea
	rl  *fakeReload
	lua string
	led string
}

func newRig(t *testing.T, mod func(*Config)) *rig {
	t.Helper()
	d := t.TempDir()
	r := &rig{clk: &fakeClock{t0}, kea: &fakeKea{}, rl: &fakeReload{}, lua: filepath.Join(d, "dns-leases.lua"), led: filepath.Join(d, "ledger.jsonl")}
	led, err := OpenLedger(r.led)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Node: SourceFwA, LuaFile: r.lua}
	if mod != nil {
		mod(&cfg)
	}
	r.e = New(cfg, r.clk, r.kea, r.rl, led, zt)
	return r
}

func (r *rig) lease(host, ip, mac string, ago, valid int64) leasezones.Lease {
	return leasezones.Lease{IP: ip, MAC: mac, Hostname: host, CLTT: r.clk.Now().Unix() - ago, ValidLft: valid}
}

func (r *rig) commit(t *testing.T, host, ip, mac string) {
	t.Helper()
	err := r.e.Event(Event{Event: "lease4_committed", Hostname: host, Address: ip, MAC: mac, CLTT: r.clk.Now().Unix(), ValidLft: 3600})
	if err != nil {
		t.Fatal(err)
	}
}

func (r *rig) file(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(r.lua)
	return string(b)
}

// ---- R-DNSN-2, R-DNSN-3 ----

func TestResolve_RDNSN2_Precedence(t *testing.T) {
	now := t0
	exp := now.Unix() + 3600
	dyn := func(name, ip, mac string, seen, expires int64) Record {
		return Record{Name: name, Address: ip, MAC: mac, Source: SourceFwA, Seen: seen, Expires: expires}
	}
	cases := []struct {
		name string
		recs []Record
		want string // canonical table
	}{
		{"one lease", []Record{dyn("pc1", "192.168.17.5", "aa", 10, exp)}, "pc1.office.example.net.\t192.168.17.5\n"},
		{"later seen wins for one MAC", []Record{dyn("pc1", "192.168.17.5", "aa", 10, exp), dyn("pc1", "192.168.17.6", "aa", 20, exp)}, "pc1.office.example.net.\t192.168.17.6\n"},
		{"tie breaks on the lower MAC", []Record{dyn("pc1", "192.168.17.6", "bb", 10, exp), dyn("pc1", "192.168.17.5", "aa", 10, exp)}, "pc1.office.example.net.\t192.168.17.5\n"},
		{"expired is not in the table", []Record{dyn("pc1", "192.168.17.5", "aa", 10, now.Unix()-1)}, ""},
		{"static holds the name", []Record{{Name: "pc1.office.example.net.", Source: SourceStatic}, dyn("pc1", "192.168.17.5", "aa", 10, exp)}, ""},
		{"static holds the address", []Record{{Name: "x.office.example.net.", Address: "192.168.17.5", Source: SourceStatic}, dyn("pc1", "192.168.17.5", "aa", 10, exp)}, ""},
		{"a fixed name of the zone table is never produced", []Record{dyn("nas", "192.168.17.9", "aa", 10, exp)}, ""},
		{"a zone that does not register", []Record{dyn("g1", "192.168.88.5", "aa", 10, exp)}, ""},
		{"fqdn under the zone domain", []Record{dyn("pc2.office.example.net", "192.168.17.7", "aa", 10, exp)}, "pc2.office.example.net.\t192.168.17.7\n"},
		{"not a single label", []Record{dyn("a.b", "192.168.17.7", "aa", 10, exp)}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Canonical(Resolve(zt, c.recs, now).Names); got != c.want {
				t.Errorf("table:\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

func TestResolve_RDNSN3_SameInputsSameHash(t *testing.T) {
	exp := t0.Unix() + 3600
	recs := []Record{
		{Name: "pc1", Address: "192.168.17.5", MAC: "aa", Source: SourceFwA, Seen: 10, Expires: exp},
		{Name: "pc1", Address: "192.168.17.6", MAC: "bb", Source: SourceFwB, Seen: 10, Expires: exp},
		{Name: "pc2", Address: "192.168.17.7", MAC: "cc", Source: SourceFwA, Seen: 5, Expires: exp},
	}
	rev := []Record{recs[2], recs[1], recs[0]}
	a, b := Hash(Resolve(zt, recs, t0).Names), Hash(Resolve(zt, rev, t0).Names)
	if a != b || a == Hash(nil) {
		t.Fatalf("hashes %s %s", a, b)
	}
	// the source of a record is not part of the table: fw-a and fw-b see the same table
	recs[0].Source, recs[1].Source = SourceFwB, SourceFwA
	if Hash(Resolve(zt, recs, t0).Names) != a {
		t.Fatal("the source changed the hash")
	}
}

func TestResolve_RDNSN2_LoserIsReported(t *testing.T) {
	exp := t0.Unix() + 3600
	res := Resolve(zt, []Record{
		{Name: "pc1", Address: "192.168.17.5", MAC: "aa", Source: SourceFwA, Seen: 10, Expires: exp},
		{Name: "pc1", Address: "192.168.17.6", MAC: "aa", Source: SourceFwB, Seen: 20, Expires: exp},
	}, t0)
	if len(res.Losers) != 1 || res.Losers[0].Rec.Address != "192.168.17.5" || res.Losers[0].Winner != "192.168.17.6" {
		t.Fatalf("%+v", res.Losers)
	}
}

// ---- ledger recovery (Zig ledger tests) ----

func TestLedger_RDNSN1_Recovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	a := Record{Name: "pc1", Address: "192.168.17.5", MAC: "aa", Source: SourceFwA, Seen: 1, Expires: 99}
	b := Record{Name: "pc2", Address: "192.168.17.6", Source: SourceFwA, Seen: 1, Expires: 99}
	for _, r := range []Record{a, b} {
		if ch, err := l.Put(r); !ch || err != nil {
			t.Fatal(ch, err)
		}
	}
	if ch, _ := l.Put(a); ch {
		t.Error("an identical put is a change")
	}
	if ch, _ := l.Del("192.168.17.6"); !ch {
		t.Error("del")
	}
	if ch, _ := l.Del("192.168.17.6"); ch {
		t.Error("a second del is a change")
	}
	// a crash tore the last line, and there is garbage in the middle
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o640)
	f.WriteString("not json\n{\"op\":\"put\",\"rec\":{\"name\":\"zz\",\"addr")
	f.Close()
	l2, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if l2.Recovered != 2 || l2.Len() != 1 {
		t.Fatalf("recovered %d, %d records", l2.Recovered, l2.Len())
	}
	if r, ok := l2.Get("192.168.17.5"); !ok || r != a {
		t.Fatalf("%+v", r)
	}
	// the file was rewritten clean: a third open skips nothing
	l3, _ := OpenLedger(path)
	if l3.Recovered != 0 || l3.Len() != 1 {
		t.Fatalf("after compaction: recovered %d, %d records", l3.Recovered, l3.Len())
	}
	// and an append after recovery starts on its own line
	l3.Put(b)
	l4, _ := OpenLedger(path)
	if l4.Len() != 2 || l4.Recovered != 0 {
		t.Fatalf("%d records, recovered %d", l4.Len(), l4.Recovered)
	}
}

func TestLedger_Compacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, _ := OpenLedger(path)
	for i := 0; i < 600; i++ {
		l.Put(Record{Name: "pc1", Address: "192.168.17.5", Source: SourceFwA, Seen: int64(i), Expires: 99})
	}
	b, _ := os.ReadFile(path)
	if n := strings.Count(string(b), "\n"); n > 300 {
		t.Fatalf("%d lines for one record", n)
	}
}

// ---- empty-Kea guard (Zig empty_guard tests) ----

func TestGuard_RDNSN4(t *testing.T) {
	var g emptyGuard
	ms := func(n int64) time.Time { return time.UnixMilli(n) }
	steps := []struct {
		live, ledger int
		at           int64
		confirm      time.Duration
		want         guardAction
	}{
		{0, 5, 1000, 0, guardApply},                      // disabled
		{0, 0, 1000, time.Minute, guardApply},            // an empty ledger is never held
		{0, 3, 1_000, time.Minute, guardHoldFirst},       // first empty holds
		{0, 3, 30_000, time.Minute, guardHoldAgain},      // early second empty holds
		{0, 3, 60_999, time.Minute, guardHoldAgain},      // one ms short
		{0, 3, 61_000, time.Minute, guardApplyConfirmed}, // late enough
		{0, 3, 70_000, time.Minute, guardHoldFirst},      // a new episode starts afresh
		{2, 3, 80_000, time.Minute, guardApply},          // a non-empty set ends it
		{0, 3, 90_000, time.Minute, guardHoldFirst},      // and the next empty is a first again
		{0, 0, 95_000, time.Minute, guardApply},          // a ledger emptied by events ends it
		{0, 3, 100_000, time.Minute, guardHoldFirst},
	}
	for i, s := range steps {
		if got := g.decide(s.live, s.ledger, ms(s.at), s.confirm); got != s.want {
			t.Fatalf("step %d: %v, want %v", i, got, s.want)
		}
	}
}

func TestEngine_RDNSN4_EmptyKeaNeverWipes(t *testing.T) {
	r := newRig(t, func(c *Config) { c.CountEvery = 100 * time.Hour }) // the count check would add reads of its own; this test counts the confirming ones
	r.kea.leases = []leasezones.Lease{r.lease("pc1", "192.168.17.5", "aa", 10, 3600)}
	ctx := context.Background()
	if err := r.e.Reconcile(ctx, "start"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.file(t), "pc1.office.example.net.") {
		t.Fatalf("file:\n%s", r.file(t))
	}
	r.kea.leases = nil
	r.e.Reconcile(ctx, "ha")
	if !strings.Contains(r.file(t), "pc1.office.example.net.") {
		t.Fatal("the first empty reply wiped the names")
	}
	if r.e.Status().EmptyHeld != 1 {
		t.Fatal("not counted")
	}
	r.clk.Advance(30 * time.Second)
	r.e.Tick(ctx) // before the confirm time nothing is read
	reads := r.kea.reads
	if !strings.Contains(r.file(t), "pc1") {
		t.Fatal("wiped early")
	}
	r.clk.Advance(31 * time.Second)
	r.e.Tick(ctx) // the confirming read is due
	if r.kea.reads != reads+1 {
		t.Fatalf("reads %d -> %d", reads, r.kea.reads)
	}
	if strings.Contains(r.file(t), "pc1") {
		t.Fatalf("a confirmed empty Kea did not clear the names:\n%s", r.file(t))
	}
}

func TestEngine_RDNSN4_UnreachableKeaKeepsNames(t *testing.T) {
	r := newRig(t, nil)
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(context.Background())
	r.kea.err = errors.New("no socket")
	if err := r.e.Reconcile(context.Background(), "start"); err == nil {
		t.Fatal("no error")
	}
	if r.e.Status().KeaUp || !strings.Contains(r.file(t), "pc1") {
		t.Fatal("names lost or Kea reported up")
	}
}

// ---- coalescing and reload (Zig reload tests) ----

func TestEngine_RDNSN4_BurstIsOneReload(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	for i, ip := range []string{"192.168.17.5", "192.168.17.6", "192.168.17.7"} {
		r.commit(t, "pc"+string(rune('1'+i)), ip, "aa")
		r.clk.Advance(200 * time.Millisecond)
		r.e.Tick(ctx)
	}
	if r.rl.calls != 0 || r.file(t) != "" {
		t.Fatalf("written before the debounce: %d reloads", r.rl.calls)
	}
	r.clk.Advance(time.Second) // 1.6 s after the first event, 1.0 s after the last: a trailing window is still open
	r.e.Tick(ctx)
	if r.rl.calls != 0 {
		t.Fatalf("rebuilt %d times before the quiet period after the last event", r.rl.calls)
	}
	r.clk.Advance(600 * time.Millisecond) // 1.6 s after the last event
	r.e.Tick(ctx)
	if r.rl.calls != 1 {
		t.Fatalf("%d reloads for one burst", r.rl.calls)
	}
	for _, n := range []string{"pc1", "pc2", "pc3"} {
		if !strings.Contains(r.file(t), n+".office.example.net.") {
			t.Errorf("%s missing", n)
		}
	}
}

// A steady stream of events slides the window but never past MaxWait after the first change (Q-DNS-6: a trailing debounce with a maximum wait).
func TestEngine_RDNSN4_TrailingDebounceHasAMaximumWait(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	for i := 0; i < 12; i++ { // one new lease per second: 12 s of stream, each within the 1.5 s quiet period of the one before
		r.commit(t, "pc"+string(rune('a'+i)), "192.168.17."+string(rune('1'+i%9))+string(rune('0'+i/9)), "aa")
		r.clk.Advance(time.Second)
		r.e.Tick(ctx)
		if i < 9 && r.rl.calls != 0 {
			t.Fatalf("rebuilt at %d s, inside the 10 s maximum wait", i+1)
		}
	}
	if r.rl.calls < 1 {
		t.Fatal("the stream starved the rebuild past the maximum wait")
	}
}

func TestEngine_RDNSN4_RenewalChangesNoReload(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if r.rl.calls != 1 {
		t.Fatal(r.rl.calls)
	}
	r.clk.Advance(time.Hour / 2)
	r.commit(t, "pc1", "192.168.17.5", "aa") // renewal: new seen and expiry, same name
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if r.rl.calls != 1 {
		t.Fatalf("a renewal reloaded dnsdist (%d)", r.rl.calls)
	}
}

func TestEngine_RDNSN4_ReloadBackoff(t *testing.T) {
	r := newRig(t, func(c *Config) { c.CountEvery, c.SafetyNet = 100*time.Hour, 100*time.Hour })
	ctx := context.Background()
	r.rl.fail = true
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx) // call 1 fails: retry in 1 s
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 60 * time.Second, 60 * time.Second}
	for i, w := range want {
		if r.rl.calls != i+1 {
			t.Fatalf("round %d: %d calls", i, r.rl.calls)
		}
		r.clk.Advance(w - time.Millisecond)
		r.e.Tick(ctx)
		if r.rl.calls != i+1 {
			t.Fatalf("round %d: retried %s early", i, time.Millisecond)
		}
		r.clk.Advance(time.Millisecond)
		r.e.Tick(ctx)
	}
	r.rl.fail = false
	r.clk.Advance(60 * time.Second)
	r.e.Tick(ctx)
	st := r.e.Status()
	if st.Reloads != 1 || st.ReloadPending {
		t.Fatalf("%+v", st)
	}
	n := r.rl.calls
	r.clk.Advance(time.Hour)
	r.e.Tick(ctx)
	if r.rl.calls != n {
		t.Fatal("reloaded again after success")
	}
}

func TestEngine_RDNSN2_ExpiryOnItsOwnClock(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.e.Event(Event{Event: "lease4_committed", Hostname: "pc1", Address: "192.168.17.5", CLTT: t0.Unix(), ValidLft: 100})
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if !strings.Contains(r.file(t), "pc1") {
		t.Fatal("no name")
	}
	r.clk.Advance(99 * time.Second)
	// the expiry is noticed by the next rebuild: a release of another lease schedules one
	r.e.Event(Event{Event: "lease4_release", Address: "192.168.17.99"})
	r.e.Event(Event{Event: "lease4_committed", Hostname: "pc2", Address: "192.168.17.6", CLTT: r.clk.Now().Unix(), ValidLft: 100})
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	f := r.file(t)
	if strings.Contains(f, "pc1") || !strings.Contains(f, "pc2") {
		t.Fatalf("expired name kept:\n%s", f)
	}
}

// R-DNSN-2 rule 2. A record leaves the table when its expiry has passed, on this node's clock, with no other event to prompt a rebuild: the engine arms a timer for
// the earliest expiry (rig K8, runs 399 to 422: the 20 collision names stayed minutes after Kea's leases had expired because no Kea lease4_expire event came for them).
func TestEngine_RDNSN2_ExpiryTimerRemovesWithoutAnEvent(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.e.Event(Event{Event: "lease4_committed", Hostname: "pc1", Address: "192.168.17.5", CLTT: t0.Unix(), ValidLft: 100})
	r.clk.Advance(30 * time.Second)
	r.e.Event(Event{Event: "lease4_committed", Hostname: "pc2", Address: "192.168.17.6", CLTT: r.clk.Now().Unix(), ValidLft: 100})
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if f := r.file(t); !strings.Contains(f, "pc1") || !strings.Contains(f, "pc2") {
		t.Fatalf("names missing:\n%s", f)
	}
	if d := r.e.NextDue(); d.IsZero() || d.Unix() > t0.Unix()+101 {
		t.Fatalf("no timer for the earliest expiry: NextDue = %v", d)
	}
	// time passes, nothing else happens: only the timer can notice pc1 (expiry t0+100), and later pc2 (t0+130)
	r.clk.Advance(70 * time.Second)
	r.e.Tick(ctx) // arms the rebuild for the expiry
	r.clk.Advance(5 * time.Second)
	r.e.Tick(ctx)
	if f := r.file(t); strings.Contains(f, "pc1") || !strings.Contains(f, "pc2") {
		t.Fatalf("pc1 kept past its expiry, or pc2 lost early:\n%s", f)
	}
	r.clk.Advance(40 * time.Second)
	r.e.Tick(ctx)
	r.clk.Advance(5 * time.Second)
	r.e.Tick(ctx)
	if f := r.file(t); strings.Contains(f, "pc2") {
		t.Fatalf("pc2 kept past its expiry:\n%s", f)
	}
}

func TestEngine_RDNSN2_RemovalByAddressOnly(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.commit(t, "pc2", "192.168.17.6", "bb")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	r.e.Event(Event{Event: "lease4_release", Address: "192.168.17.5"}) // no host name needed
	r.e.Event(Event{Event: "lease4_expire", Address: "192.168.17.77"}) // a stale event for an unknown address is harmless
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if f := r.file(t); strings.Contains(f, "pc1") || !strings.Contains(f, "pc2") {
		t.Fatal(f)
	}
}

// ---- triggers (R-DNSN-4) ----

func TestEngine_RDNSN4_CountCheckEscalatesOnlyOnMismatch(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Poll = true }) // the fallback polling is what these two tests exercise
	ctx := context.Background()
	r.kea.leases = []leasezones.Lease{r.lease("pc1", "192.168.17.5", "aa", 10, 3600)}
	r.kea.assigned = 1
	r.e.Reconcile(ctx, "start")
	base := r.kea.reads
	r.clk.Advance(61 * time.Second)
	r.e.Tick(ctx)
	if r.kea.counts != 1 || r.kea.reads != base {
		t.Fatalf("matching counts read the leases: counts=%d reads=%d", r.kea.counts, r.kea.reads-base)
	}
	r.kea.assigned = 2 // a lease the ledger does not know
	r.kea.leases = append(r.kea.leases, r.lease("pc2", "192.168.17.6", "bb", 5, 3600))
	r.clk.Advance(61 * time.Second)
	r.e.Tick(ctx)
	r.clk.Advance(2 * time.Second) // the mismatch reconcile rebuilds through the debounce (R-DNSN-4)
	r.e.Tick(ctx)
	if r.kea.reads != base+1 || !strings.Contains(r.file(t), "pc2") {
		t.Fatalf("mismatch did not reconcile: reads %d\n%s", r.kea.reads-base, r.file(t))
	}
	r.clk.Advance(61 * time.Second) // counts agree again
	r.e.Tick(ctx)
	if r.kea.reads != base+1 {
		t.Fatal("escalated without a mismatch")
	}
	// a persistent mismatch (Kea counts a lease with no name that expired) is read once, not every minute
	r.kea.assigned = 5
	r.clk.Advance(61 * time.Second)
	r.e.Tick(ctx)
	r.clk.Advance(61 * time.Second)
	r.e.Tick(ctx)
	if r.kea.reads != base+2 {
		t.Fatalf("a standing mismatch read %d times", r.kea.reads-base-1)
	}
}

// R-DNSN-4, rig run 651 K3.reloads: a standby learns a burst of replicated leases only through count-mismatch reconciles, one per lease-file change (about every 2 s).
// Each used to build and reload at once (7 reloads in 19 s, limit 6); now they share the trailing debounce, so a 20 s burst costs the two prompt rebuilds before it
// counts as a burst (Q-DNS-6, rig run 793) and then one per MaxWait: at most 4.
func TestEngine_RDNSN4_CountMismatchBurstCoalescesReloads(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.e.Reconcile(ctx, "start")
	base := r.rl.calls
	for i := 0; i < 10; i++ { // 20 s: every 2 s Kea holds 3 more leases than the ledger
		for j := 0; j < 3; j++ {
			ip := fmt.Sprintf("192.168.17.%d", 10+i*3+j)
			r.kea.leases = append(r.kea.leases, r.lease(fmt.Sprintf("pc%d-%d", i, j), ip, fmt.Sprintf("%02x%02x", i, j), 5, 3600))
		}
		r.kea.assigned = len(r.kea.leases)
		r.e.ScheduleCountCheck()
		r.clk.Advance(2 * time.Second)
		r.e.Tick(ctx)
	}
	r.clk.Advance(12 * time.Second) // the last rebuild is at most MaxWait after the previous one
	r.e.Tick(ctx)
	if n := r.rl.calls - base; n < 1 || n > 4 {
		t.Fatalf("%d reloads for a 20 s replicated burst (want 1..4)", n)
	}
	if !strings.Contains(r.file(t), "pc9-2.office.example.net.") {
		t.Fatalf("the last lease never reached the table:\n%s", r.file(t))
	}
}

// Q-DNS-6, R-DNSN-4: one replicated lease after a quiet moment is rebuilt in about the debounce, even when another build ran a few seconds before; only a burst
// of count-mismatch reconciles is spaced (rig run 789: the standby took 8 to 9 s, limit 6, because any build within MaxWait spaced the next).
func TestEngine_QDNS6_LoneReplicatedLeaseIsPrompt(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.e.Reconcile(ctx, "start") // a build: lastBuild is now
	r.clk.Advance(3 * time.Second)
	base := r.rl.calls
	r.kea.leases = append(r.kea.leases, r.lease("lone", "192.168.17.77", "0177", 5, 3600))
	r.kea.assigned = len(r.kea.leases)
	r.e.ScheduleCountCheck()
	r.clk.Advance(2 * time.Second) // the count check runs: 5 s after the build, a lone mismatch
	r.e.Tick(ctx)
	r.clk.Advance(2 * time.Second) // Debounce (1.5 s) and a little; the old spacing waited until 10 s after the build
	r.e.Tick(ctx)
	if r.rl.calls != base+1 || !strings.Contains(r.file(t), "lone.office.example.net.") {
		t.Fatalf("2 s after the count check: %d reloads, file:\n%s", r.rl.calls-base, r.file(t))
	}
}

// Q-DNS-6, R-DNSN-4, rig run 793: a cleanup's removal reconcile and the next replicated lease 2 s later are two reconciles, not a burst; the lease is rebuilt in
// about the debounce (the standby took 8 s, limit 6, when a pair already counted as a burst and spaced the lease to MaxWait after the removal's build).
func TestEngine_QDNS6_RemovalThenLeaseIsPrompt(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.kea.leases = []leasezones.Lease{r.lease("old1", "192.168.17.31", "0131", 5, 3600), r.lease("old2", "192.168.17.32", "0132", 5, 3600)}
	r.kea.assigned = 2
	r.e.Reconcile(ctx, "start")
	r.clk.Advance(30 * time.Second)
	r.e.Tick(ctx)
	r.kea.leases, r.kea.assigned = r.kea.leases[:1], 1 // the test cleanup: one lease goes
	r.e.ScheduleCountCheck()
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx) // the removal reconcile
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx) // its rebuild (Debounce)
	base := r.rl.calls
	r.kea.leases = append(r.kea.leases, r.lease("n2host", "192.168.17.100", "0100", 5, 3600))
	r.kea.assigned = 2
	r.e.ScheduleCountCheck()
	r.clk.Advance(2 * time.Second) // the count check: 2 s after the removal reconcile, 2 s after its build
	r.e.Tick(ctx)
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if r.rl.calls != base+1 || !strings.Contains(r.file(t), "n2host.office.example.net.") {
		t.Fatalf("2 s after the count check: %d reloads, file:\n%s", r.rl.calls-base, r.file(t))
	}
}

func TestEngine_RDNSN4_HAStateChangeReconciles(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Poll = true }) // the fallback polling is what these two tests exercise
	ctx := context.Background()
	r.kea.ha = "partner-down"
	r.e.Tick(ctx)
	r.clk.Advance(61 * time.Second)
	r.e.Tick(ctx) // first sight of a state: remembered
	base := r.kea.reads
	r.kea.ha = "hot-standby"
	r.clk.Advance(61 * time.Second)
	r.e.Tick(ctx)
	if r.kea.reads != base+1 || r.e.Status().LastReason != "kea-ha-state" {
		t.Fatalf("reads %d, reason %q", r.kea.reads-base, r.e.Status().LastReason)
	}
}

func TestEngine_RDNSN4_SafetyNetWithJitter(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Poll = true
		c.Jitter = func(max time.Duration) time.Duration { return 2 * time.Minute }
	})
	ctx := context.Background()
	r.kea.assigned = 0
	r.clk.Advance(16 * time.Minute)
	r.e.Tick(ctx)
	if r.kea.reads != 0 {
		t.Fatal("ran before net+jitter")
	}
	r.clk.Advance(time.Minute + time.Second)
	r.e.Tick(ctx)
	if r.kea.reads != 1 || r.e.Status().LastReason != "safety-net" {
		t.Fatalf("reads %d", r.kea.reads)
	}
}

func TestEngine_RDNSN4_ReconcileAddsAndRemoves(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.commit(t, "gone", "192.168.17.9", "aa")
	r.kea.leases = []leasezones.Lease{r.lease("pc1", "192.168.17.5", "bb", 10, 3600)}
	r.e.Reconcile(ctx, "vrrp")
	f := r.file(t)
	if !strings.Contains(f, "pc1.office") || strings.Contains(f, "gone") {
		t.Fatal(f)
	}
	if st := r.e.Status(); st.LastReason != "vrrp" || st.Names != 1 {
		t.Fatalf("%+v", st)
	}
}

// ---- hook intake and the socket ----

func TestHookEvents(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	evs, err := HookEvents("lease4_committed", env(map[string]string{"KEA_LEASE4_ADDRESS": "192.168.17.5", "KEA_LEASE4_HOSTNAME": "PC1.", "KEA_LEASE4_HWADDR": "aa:bb",
		"KEA_LEASE4_VALID_LIFETIME": "3600", "KEA_LEASE4_CLTT": "100"}))
	if err != nil || len(evs) != 1 || evs[0].Hostname != "PC1." || evs[0].ValidLft != 3600 || evs[0].CLTT != 100 {
		t.Fatalf("%+v %v", evs, err)
	}
	// the older variable names
	evs, err = HookEvents("lease4_release", env(map[string]string{"LEASE4_ADDRESS": "192.168.17.5"}))
	if err != nil || len(evs) != 1 || !evs[0].Removal() {
		t.Fatalf("%+v %v", evs, err)
	}
	// a batch, one entry without an address
	evs, err = HookEvents("leases4_committed", env(map[string]string{"KEA_LEASES4_SIZE": "3",
		"KEA_LEASES4_AT0_ADDRESS": "192.168.17.5", "KEA_LEASES4_AT0_HOSTNAME": "a",
		"KEA_LEASES4_AT2_ADDRESS": "192.168.17.7", "KEA_LEASES4_AT2_HOSTNAME": "c"}))
	if err != nil || len(evs) != 2 || evs[1].Address != "192.168.17.7" {
		t.Fatalf("%+v %v", evs, err)
	}
	for _, bad := range []struct{ p string }{{"lease6_committed"}, {"lease4_committed"}} {
		if _, err := HookEvents(bad.p, env(nil)); err == nil {
			t.Errorf("%s accepted", bad.p)
		}
	}
	if _, err := HookEvents("leases4_committed", env(map[string]string{"KEA_LEASES4_SIZE": "100000"})); err == nil {
		t.Error("huge batch accepted")
	}
}

func TestSocket_RDNSN7_EventStatusLeases(t *testing.T) {
	r := newRig(t, nil)
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := Listen(sock, -1, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, ln, r.e)
	evs, _ := HookEvents("lease4_committed", func(k string) string {
		return map[string]string{"KEA_LEASE4_ADDRESS": "192.168.17.5", "KEA_LEASE4_HOSTNAME": "pc1", "KEA_LEASE4_VALID_LIFETIME": "3600"}[k]
	})
	if err := SendHook(sock, evs); err != nil {
		t.Fatal(err)
	}
	r.clk.Advance(2 * time.Second)
	// SendHook returns when the event is written; Serve ingests it in its own goroutine, so under load a Tick right away can run before the
	// event is in the table. Tick until the engine has it (bounded), then check.
	var resp *Response
	for i := 0; i < 200; i++ {
		r.e.Tick(ctx)
		resp, err = Call(sock, Request{Cmd: "status"}, 15*time.Second)
		if err == nil && resp.Status.Names == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || resp.Status.Names != 1 || resp.Status.TableHash == "" {
		t.Fatalf("%+v %v", resp, err)
	}
	resp, err = Call(sock, Request{Cmd: "leases"}, 15*time.Second)
	if err != nil || len(resp.Rows) != 1 || resp.Rows[0].Name != "pc1.office.example.net." || resp.Rows[0].Source != SourceFwA {
		t.Fatalf("%+v %v", resp, err)
	}
	if _, err := Call(sock, Request{Cmd: "nonsense"}, 15*time.Second); err == nil {
		t.Fatal("unknown command accepted")
	}
	r.kea.leases = []leasezones.Lease{r.lease("pc9", "192.168.17.9", "aa", 1, 3600)}
	// CI runners are loaded: reconcile reads Kea, writes the file and reloads dnsdist, so the calls of this test get 15 s, not 1
	if _, err := Call(sock, Request{Cmd: "reconcile"}, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.file(t), "pc9") {
		t.Fatal("reconcile over the socket did nothing")
	}
}

func TestDnsdistReloader_LEASED52(t *testing.T) {
	cases := []struct {
		name, out string
		err       error
		ok        bool
	}{
		{"reloaded", "reloaded: 3 hosts\n", nil, true},
		{"error line", "error: boom\n", nil, false},
		{"no output", "", nil, false},
		{"non-zero exit", "reloaded", errors.New("exit 1"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var argv []string
			r := &DnsdistReloader{Client: "/etc/dmz/dns-client.lua", Run: func(_ context.Context, a ...string) (string, error) { argv = a; return c.out, c.err }}
			if err := r.Reload(context.Background()); (err == nil) != c.ok {
				t.Fatal(err)
			}
			if strings.Join(argv, " ") != "dnsdist -C /etc/dmz/dns-client.lua -c -e dmzReload()" {
				t.Fatal(argv)
			}
		})
	}
}

// TestKea_RDNSN4_AssignedParsesTheRealAnswer: statistic-get-all as Kea sends it ([value, "timestamp"] samples, newest first) is summed over the subnets.
func TestKea_RDNSN4_AssignedParsesTheRealAnswer(t *testing.T) {
	args := json.RawMessage(`{"subnet[1].assigned-addresses": [[3, "2026-11-08 22:49:50.123456"], [2, "2026-11-08 22:40:00.000000"]],
		"subnet[2].assigned-addresses": [[4, "2026-11-08 22:49:50.123456"]], "subnet[1].total-addresses": [[250, "2026-11-08 22:49:50.123456"]],
		"pkt4-received": [[9, "2026-11-08 22:49:50.123456"]]}`)
	n, err := parseAssigned(args)
	if err != nil || n != 7 {
		t.Fatalf("assigned %d, err %v (want 7)", n, err)
	}
	if _, err := parseAssigned(json.RawMessage(`{"subnet[1].assigned-addresses": [["x", "t"]]}`)); err == nil {
		t.Fatal("a non-numeric value is accepted")
	}
}

// ---- Q-DNS-6: the table is pushed to dnsdist live ----

type fakePush struct {
	fakeReload
	pushes int
	last   []leasezones.Name
}

func (p *fakePush) Push(_ context.Context, names []leasezones.Name) error {
	p.pushes++
	if p.fail {
		return errors.New("error: console down")
	}
	p.last = append([]leasezones.Name(nil), names...)
	return nil
}

func newLiveRig(t *testing.T) (*rig, *fakePush) {
	t.Helper()
	d := t.TempDir()
	p := &fakePush{}
	r := &rig{clk: &fakeClock{t0}, kea: &fakeKea{}, rl: &p.fakeReload, lua: filepath.Join(d, "dns-leases.lua"), led: filepath.Join(d, "ledger.jsonl")}
	led, err := OpenLedger(r.led)
	if err != nil {
		t.Fatal(err)
	}
	r.e = New(Config{Node: SourceFwA, LuaFile: r.lua, Live: true, CountEvery: 100 * time.Hour, SafetyNet: 100 * time.Hour}, r.clk, r.kea, p, led, zt)
	return r, p
}

// TestEngine_QDNS6_LivePushWritesNoFile: a lease is pushed once after the debounce, a renewal that changes no name pushes nothing, and no names file is written.
func TestEngine_QDNS6_LivePushWritesNoFile(t *testing.T) {
	r, p := newLiveRig(t)
	ctx := context.Background()
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if p.pushes != 1 || len(p.last) != 1 || p.last[0].Name != "pc1.office.example.net." {
		t.Fatalf("pushes %d, table %+v", p.pushes, p.last)
	}
	r.clk.Advance(time.Hour / 2)
	r.commit(t, "pc1", "192.168.17.5", "aa") // a renewal
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if p.pushes != 1 {
		t.Fatalf("a renewal pushed (%d)", p.pushes)
	}
	if _, err := os.Stat(r.lua); err == nil {
		t.Fatal("a names file was written")
	}
	if st := r.e.Status(); st.Reloads != 1 {
		t.Fatalf("status reloads %d", st.Reloads)
	}
}

// TestEngine_QDNS6_FirstBuildPushes: the first build after the start pushes even an empty table (dnsdist may have restarted and lost the names).
func TestEngine_QDNS6_FirstBuildPushes(t *testing.T) {
	r, p := newLiveRig(t)
	if err := r.e.ReloadNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.pushes != 1 {
		t.Fatalf("pushes %d", p.pushes)
	}
}

// TestEngine_QDNS6_PushFailureRetries: a failed push keeps the old table in dnsdist and is retried with the backoff until it works.
func TestEngine_QDNS6_PushFailureRetries(t *testing.T) {
	r, p := newLiveRig(t)
	ctx := context.Background()
	p.fail = true
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if p.pushes != 1 || !r.e.Status().ReloadPending {
		t.Fatalf("pushes %d pending %v", p.pushes, r.e.Status().ReloadPending)
	}
	p.fail = false
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if p.pushes != 2 || len(p.last) != 1 || r.e.Status().ReloadPending {
		t.Fatalf("pushes %d table %+v pending %v", p.pushes, p.last, r.e.Status().ReloadPending)
	}
}

// TestDnsdistReloader_QDNS6_PushSequence: begin, the names in chunks, commit; every console argument stays small; only the commit's "reloaded" is success.
func TestDnsdistReloader_QDNS6_PushSequence(t *testing.T) {
	var calls []string
	rl := &DnsdistReloader{Client: "/etc/dmz/dns-client.lua", Run: func(_ context.Context, argv ...string) (string, error) {
		calls = append(calls, argv[len(argv)-1])
		if strings.HasPrefix(argv[len(argv)-1], "dmzLeasesCommit") {
			return "reloaded: 1300 lease names, 0 ignored\n", nil
		}
		return "pending\n", nil
	}}
	var names []leasezones.Name
	for i := 0; i < 1300; i++ {
		names = append(names, leasezones.Name{Name: fmt.Sprintf("h%d.iso1.test.", i), IP: "192.168.17.5"})
	}
	if err := rl.Push(context.Background(), names); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 5 || calls[0] != "dmzLeasesBegin()" || calls[4] != "dmzLeasesCommit()" || !strings.HasPrefix(calls[1], `dmzLeasesAdd({["h0.iso1.test."]={a={"192.168.17.5"}},`) {
		t.Fatalf("%d calls: %.80q ... %.40q", len(calls), calls[1], calls[len(calls)-1])
	}
	for _, c := range calls {
		if len(c) > 100000 {
			t.Fatalf("an argument of %d bytes", len(c))
		}
	}
	bad := &DnsdistReloader{Run: func(_ context.Context, argv ...string) (string, error) { return "error: nope\n", nil }}
	if err := bad.Push(context.Background(), names[:2]); err == nil {
		t.Fatal("an error answer is accepted")
	}
}

// TestLedger_QDNS6_OneFsyncPerWindow: appends are written at once and fsynced once when the table is built (the end of the debounce window), not once per event;
// nothing is synced when nothing was appended; Close syncs; what was appended is readable after a reopen.
func TestLedger_QDNS6_OneFsyncPerWindow(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		r.commit(t, fmt.Sprintf("pc%d", i), fmt.Sprintf("192.168.17.%d", 10+i), "aa")
	}
	if r.e.ledger.syncs != 0 {
		t.Fatalf("%d fsyncs before the window ended", r.e.ledger.syncs)
	}
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if r.e.ledger.syncs != 1 {
		t.Fatalf("%d fsyncs for one window of five events", r.e.ledger.syncs)
	}
	r.e.ReloadNow(ctx) // builds again with nothing appended
	if r.e.ledger.syncs != 1 {
		t.Fatalf("a build with nothing appended synced (%d)", r.e.ledger.syncs)
	}
	r.commit(t, "late", "192.168.17.99", "bb")
	if err := r.e.ledger.Close(); err != nil || r.e.ledger.syncs != 2 {
		t.Fatalf("close: %v, fsyncs %d", err, r.e.ledger.syncs)
	}
	back, err := OpenLedger(r.led)
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	if back.Len() != 6 {
		t.Fatalf("%d records after a reopen, want 6", back.Len())
	}
}

// ---- R-DNSN-12: denied names and first holder keeps ----

func TestResolve_RDNSN12_FirstHolderKeeps(t *testing.T) {
	exp := t0.Unix() + 3600
	dyn := func(name, ip, mac string, seen, since, expires int64) Record {
		return Record{Name: name, Address: ip, MAC: mac, Source: SourceFwA, Seen: seen, Since: since, Expires: expires}
	}
	cases := []struct {
		name string
		recs []Record
		want string
	}{
		{"a later MAC cannot take a bound name", []Record{dyn("nas2", "192.168.17.5", "aa", 500, 10, exp), dyn("nas2", "192.168.17.6", "bb", 900, 900, exp)}, "nas2.office.example.net.\t192.168.17.5\n"},
		{"the holder's renewal does not matter", []Record{dyn("nas2", "192.168.17.6", "bb", 900, 900, exp), dyn("nas2", "192.168.17.5", "aa", 2000, 10, exp)}, "nas2.office.example.net.\t192.168.17.5\n"},
		{"upper-case MAC is the same MAC", []Record{dyn("nas2", "192.168.17.5", "AA", 100, 10, exp), dyn("nas2", "192.168.17.7", "aa", 200, 10, exp)}, "nas2.office.example.net.\t192.168.17.7\n"},
		{"the holder's lease expired: the name is free", []Record{dyn("nas2", "192.168.17.5", "aa", 500, 10, t0.Unix()-1), dyn("nas2", "192.168.17.6", "bb", 900, 900, exp)}, "nas2.office.example.net.\t192.168.17.6\n"},
		{"no Since falls back to Seen", []Record{dyn("nas2", "192.168.17.5", "aa", 10, 0, exp), dyn("nas2", "192.168.17.6", "bb", 20, 0, exp)}, "nas2.office.example.net.\t192.168.17.5\n"},
		{"the same MAC may move to another address", []Record{dyn("nas2", "192.168.17.5", "aa", 10, 10, exp), dyn("nas2", "192.168.17.9", "aa", 50, 10, exp)}, "nas2.office.example.net.\t192.168.17.9\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Canonical(Resolve(zt, c.recs, t0).Names); got != c.want {
				t.Errorf("table:\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

func TestResolve_RDNSN12_DeniedNames(t *testing.T) {
	exp := t0.Unix() + 3600
	for _, h := range []string{"wpad", "WPAD", "Wpad.", " wpad ", "wpad.office.example.net", "WPAD.Office.Example.Net.", "isatap", "ISATAP.", "localhost", "LocalHost"} {
		t.Run(h, func(t *testing.T) {
			res := Resolve(zt, []Record{{Name: h, Address: "192.168.17.5", MAC: "aa", Source: SourceFwA, Seen: 10, Expires: exp}}, t0)
			if len(res.Names) != 0 || len(res.Skips) != 1 || !strings.Contains(res.Skips[0].Why, "may not be claimed") {
				t.Fatalf("%+v", res)
			}
		})
	}
	for _, h := range []string{"wpad.evil.net", "wpad.localhost", "a.wpad", "wpad2", "mywpad", "wpad_"} { // dotted names are no label; look-alikes are fine or refused by the label rule
		res := Resolve(zt, []Record{{Name: h, Address: "192.168.17.5", MAC: "aa", Source: SourceFwA, Seen: 10, Expires: exp}}, t0)
		for _, n := range res.Names {
			if strings.HasPrefix(n.Name, "wpad.") {
				t.Errorf("%q became %s", h, n.Name)
			}
		}
	}
}

// A MAC that renews keeps its Since; a new MAC does not inherit it; expiry releases the name.
func TestEngine_RDNSN12_BindingAndExpiry(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	commit := func(host, ip, mac string, valid int64) {
		r.e.Event(Event{Event: "lease4_committed", Hostname: host, Address: ip, MAC: mac, CLTT: r.clk.Now().Unix(), ValidLft: valid})
	}
	tick := func() { r.clk.Advance(2 * time.Second); r.e.Tick(ctx) }
	commit("nas2", "192.168.17.5", "aa", 100)
	tick()
	commit("nas2", "192.168.17.6", "bb", 3600) // the contest: no name for bb
	tick()
	if f := r.file(t); !strings.Contains(f, "192.168.17.5") || strings.Contains(f, "192.168.17.6") {
		t.Fatalf("bb took the name:\n%s", f)
	}
	r.clk.Advance(50 * time.Second)
	commit("nas2", "192.168.17.5", "AA", 100) // the holder renews (moves seen later), still the holder
	tick()
	if f := r.file(t); !strings.Contains(f, "192.168.17.5") {
		t.Fatalf("renewal lost the name:\n%s", f)
	}
	r.clk.Advance(200 * time.Second)            // aa's lease ends; bb's is still active
	commit("other", "192.168.17.8", "cc", 3600) // any change schedules the rebuild that notices the expiry
	tick()
	if f := r.file(t); !strings.Contains(f, "192.168.17.6") || strings.Contains(f, "192.168.17.5") {
		t.Fatalf("the name was not released on expiry:\n%s", f)
	}
}
