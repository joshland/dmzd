// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
)

// forwardServer is a stand-in for the dmzd API on a unix socket: it records the events of every POST /v1/dns/forward.
func forwardServer(t *testing.T, status int) (sock string, got func() [][]Event) {
	t.Helper()
	sock = filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var batches [][]Event
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []Event `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/v1/dns/forward" || r.Method != http.MethodPost {
			w.WriteHeader(404)
			return
		}
		mu.Lock()
		batches = append(batches, body.Events)
		mu.Unlock()
		w.WriteHeader(status)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return sock, func() [][]Event { mu.Lock(); defer mu.Unlock(); return append([][]Event(nil), batches...) }
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// TestForwarder_QDNS6_BatchesEvents: events that arrive together leave in one call, in order.
func TestForwarder_QDNS6_BatchesEvents(t *testing.T) {
	sock, got := forwardServer(t, 200)
	f := &Forwarder{Socket: sock, Window: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.Run(ctx)
	f.Add([]Event{{Event: "lease4_committed", Address: "192.168.17.5", Hostname: "a"}, {Event: "lease4_committed", Address: "192.168.17.6", Hostname: "b"}})
	f.Add([]Event{{Event: "lease4_release", Address: "192.168.17.7"}})
	waitFor(t, func() bool { return len(got()) >= 1 })
	b := got()
	if len(b) != 1 || len(b[0]) != 3 || b[0][0].Hostname != "a" || b[0][2].Event != "lease4_release" {
		t.Fatalf("batches %+v", b)
	}
}

// TestForwarder_QDNS6_NoPeerNoCall: with no peer configured the events are dropped before any call.
func TestForwarder_QDNS6_NoPeerNoCall(t *testing.T) {
	sock, got := forwardServer(t, 200)
	f := &Forwarder{Socket: sock, Enabled: func() bool { return false }, Window: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.Run(ctx)
	f.Add([]Event{{Event: "lease4_committed", Address: "192.168.17.5"}})
	time.Sleep(150 * time.Millisecond)
	if n := len(got()); n != 0 {
		t.Fatalf("%d calls without a peer", n)
	}
}

// TestForwarder_QDNS6_QueueIsBounded: a peer that never answers does not grow memory: past the queue the events are dropped and counted.
func TestForwarder_QDNS6_QueueIsBounded(t *testing.T) {
	f := &Forwarder{Socket: filepath.Join(t.TempDir(), "none.sock")} // no Run: nothing drains the queue
	var evs []Event
	for i := 0; i < forwardQueue+50; i++ {
		evs = append(evs, Event{Event: "lease4_committed", Address: "192.168.17.5"})
	}
	f.Add(evs)
	f.mu.Lock()
	d := f.dropped
	f.mu.Unlock()
	if len(f.ch) != forwardQueue || d != 50 {
		t.Fatalf("queued %d, dropped %d", len(f.ch), d)
	}
}

// TestHandle_QDNS6_RemoteEventsAreNotForwarded: an event from the hook is forwarded, one that came through the API (the peer's or an external DHCP server's) is not.
func TestHandle_QDNS6_RemoteEventsAreNotForwarded(t *testing.T) {
	r := newRig(t, nil)
	var n int
	r.e.SetForward(func(evs []Event) { n += len(evs) })
	ev := []Event{{Event: "lease4_committed", Address: "192.168.17.5", Hostname: "pc1", MAC: "aa", ValidLft: 3600, CLTT: r.clk.Now().Unix()}}
	if resp := Handle(context.Background(), r.e, Request{Cmd: "event", Events: ev}); !resp.OK || n != 1 {
		t.Fatalf("local event: %+v forwarded %d", resp, n)
	}
	if resp := Handle(context.Background(), r.e, Request{Cmd: "event", Events: ev, Remote: true}); !resp.OK || n != 1 {
		t.Fatalf("remote event: %+v forwarded %d", resp, n)
	}
}

// ---- Q-DNS-6: the loop is driven by events, not a ticker ----

// TestWatch_QDNS6_SeesWritesAndRenames: a write to a watched file and a rename over it are reported; another file in the directory is not.
func TestWatch_QDNS6_SeesWritesAndRenames(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "kea-leases4.csv")
	if err := os.WriteFile(target, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Watch(ctx, []string{target}, func(p string) { got <- p }) }()
	// the watch is set up inside Watch's goroutine: write until the first event arrives (under load that can take a while)
	seenWrite := false
	for i := 0; i < 100 && !seenWrite; i++ {
		f, err := os.OpenFile(target, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("b\n")
		f.Close()
		select {
		case p := <-got:
			if p != target {
				t.Fatalf("path %q", p)
			}
			seenWrite = true
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !seenWrite {
		t.Fatal("a write was not seen")
	}
	time.Sleep(50 * time.Millisecond) // the writes of the loop above may still be on their way
	for len(got) > 0 {
		<-got
	}
	tmp := filepath.Join(dir, "kea-leases4.csv.2")
	os.WriteFile(tmp, []byte("c\n"), 0o644)
	select {
	case p := <-got:
		t.Fatalf("an unrelated file was reported: %q", p)
	case <-time.After(150 * time.Millisecond):
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if p != target {
			t.Fatalf("path %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a rename over the file was not seen")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not return when the context ended")
	}
}

// TestEngine_QDNS6_NextDueAndScheduledCountCheck: NextDue is the earliest due time; a scheduled count check runs after the debounce and escalates on a mismatch.
func TestEngine_QDNS6_NextDueAndScheduledCountCheck(t *testing.T) {
	r := newRig(t, func(c *Config) { c.CountEvery, c.SafetyNet = 100*time.Hour, 200*time.Hour })
	ctx := context.Background()
	if d := r.e.NextDue(); !d.IsZero() {
		t.Fatalf("an idle engine without the fallback has nothing due: %v", d) // Q-DNS-6: no periodic work
	}
	r.e.EnablePolling() // the fallback (the lease-file watch cannot run): the drift check is due again
	if d := r.e.NextDue(); !d.Equal(r.clk.Now().Add(100 * time.Hour)) {
		t.Fatalf("with the fallback the drift check is due: %v", d)
	}
	r.commit(t, "pc1", "192.168.17.5", "aa")
	if d := r.e.NextDue(); !d.Equal(r.clk.Now().Add(1500 * time.Millisecond)) {
		t.Fatalf("after an event the rebuild is due first: %v", d)
	}
	select {
	case <-r.e.Woken():
	default:
		t.Fatal("an event did not wake the loop")
	}
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	r.kea.assigned = 2 // Kea says 2 leases, the ledger has 1
	r.kea.leases = []leasezones.Lease{r.lease("pc1", "192.168.17.5", "aa", 10, 3600), r.lease("pc2", "192.168.17.6", "bb", 10, 3600)}
	before := r.kea.counts
	r.e.ScheduleCountCheck()
	r.e.Tick(ctx)
	if r.kea.counts != before {
		t.Fatal("the count check ran before the debounce")
	}
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if r.kea.counts != before+1 {
		t.Fatalf("count checks %d -> %d", before, r.kea.counts)
	}
	if st := r.e.Status(); st.Reconciles < 1 {
		t.Fatalf("a mismatch did not escalate to a reconcile: %+v", st)
	}
}

// TestEngine_QDNS6_KickPushesAgain: after a kick the next build pushes the table although no name changed (dnsdist restarted and lost it).
func TestEngine_QDNS6_KickPushesAgain(t *testing.T) {
	r, p := newLiveRig(t)
	ctx := context.Background()
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if p.pushes != 1 {
		t.Fatalf("pushes %d", p.pushes)
	}
	if resp := Handle(ctx, r.e, Request{Cmd: "kick"}); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	r.e.Tick(ctx)
	if p.pushes != 1 {
		t.Fatal("pushed before the debounce")
	}
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	if p.pushes != 2 || len(p.last) != 1 {
		t.Fatalf("pushes %d table %+v", p.pushes, p.last)
	}
}

// ---- Q-DNS-6: deltas ----

// fakePatch is a fakePush that also takes deltas and keeps what "dnsdist" holds, so the tests can tell a full push from a delta.
type fakePatch struct {
	fakePush
	patches    int
	lastPuts   []leasezones.Name
	lastDels   []string
	held       map[string]string
	patchFail  bool
	lieAbout   int // when not 0, the entry count the fake reports instead of the true one (dnsdist lost the table)
	fullPushes int
}

func (p *fakePatch) Push(ctx context.Context, names []leasezones.Name) error {
	if err := p.fakePush.Push(ctx, names); err != nil {
		return err
	}
	p.fullPushes++
	p.held = map[string]string{}
	for _, n := range names {
		p.held[n.Name] = n.IP
	}
	return nil
}

func (p *fakePatch) Patch(_ context.Context, puts []leasezones.Name, dels []string) (int, error) {
	p.patches++
	if p.patchFail {
		return 0, errors.New("error: console down")
	}
	p.lastPuts, p.lastDels = puts, dels
	for _, d := range dels {
		delete(p.held, d)
	}
	for _, n := range puts {
		p.held[n.Name] = n.IP
	}
	if p.lieAbout != 0 {
		return p.lieAbout, nil
	}
	return len(p.held), nil
}

func newPatchRig(t *testing.T) (*rig, *fakePatch) {
	t.Helper()
	d := t.TempDir()
	p := &fakePatch{}
	r := &rig{clk: &fakeClock{t0}, kea: &fakeKea{}, rl: &p.fakeReload, lua: filepath.Join(d, "dns-leases.lua"), led: filepath.Join(d, "ledger.jsonl")}
	led, err := OpenLedger(r.led)
	if err != nil {
		t.Fatal(err)
	}
	r.e = New(Config{Node: SourceFwA, LuaFile: r.lua, Live: true, CountEvery: 100 * time.Hour, SafetyNet: 100 * time.Hour}, r.clk, r.kea, p, led, zt)
	return r, p
}

func (r *rig) settle(t *testing.T) {
	t.Helper()
	r.clk.Advance(2 * time.Second)
	if err := r.e.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestEngine_QDNS6_TrickleIsDeltas: the first push is the whole table; each later lease is a delta that carries only that name; a release is a delta with the name to delete.
func TestEngine_QDNS6_TrickleIsDeltas(t *testing.T) {
	r, p := newPatchRig(t)
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.settle(t)
	if p.fullPushes != 1 || p.patches != 0 {
		t.Fatalf("first push: full %d patches %d", p.fullPushes, p.patches)
	}
	for i, h := range []string{"pc2", "pc3", "pc4"} {
		r.commit(t, h, fmt.Sprintf("192.168.17.%d", 6+i), "aa")
		r.settle(t)
	}
	if p.fullPushes != 1 || p.patches != 3 || len(p.lastPuts) != 1 || p.lastPuts[0].Name != "pc4.office.example.net." || len(p.lastDels) != 0 {
		t.Fatalf("full %d patches %d last %+v %v", p.fullPushes, p.patches, p.lastPuts, p.lastDels)
	}
	if len(p.held) != 4 {
		t.Fatalf("dnsdist holds %d", len(p.held))
	}
	if err := r.e.Event(Event{Event: "lease4_release", Address: "192.168.17.6"}); err != nil {
		t.Fatal(err)
	}
	r.settle(t)
	if p.patches != 4 || len(p.lastPuts) != 0 || len(p.lastDels) != 1 || p.lastDels[0] != "pc2.office.example.net." || len(p.held) != 3 {
		t.Fatalf("release: patches %d puts %+v dels %v held %d", p.patches, p.lastPuts, p.lastDels, len(p.held))
	}
	// a renewal changes no name: nothing is sent
	r.clk.Advance(time.Hour / 2)
	r.commit(t, "pc3", "192.168.17.7", "aa")
	r.settle(t)
	if p.patches != 4 || p.fullPushes != 1 {
		t.Fatalf("a renewal was pushed: patches %d full %d", p.patches, p.fullPushes)
	}
}

// TestEngine_QDNS6_WrongCountPushesWhole: when dnsdist reports another number of entries than the table has, the whole table is pushed at once.
func TestEngine_QDNS6_WrongCountPushesWhole(t *testing.T) {
	r, p := newPatchRig(t)
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.settle(t)
	p.lieAbout = 99 // dnsdist "holds" something else: it lost the table
	r.commit(t, "pc2", "192.168.17.6", "aa")
	r.settle(t)
	if p.patches != 1 || p.fullPushes != 2 || len(p.held) != 2 {
		t.Fatalf("patches %d full %d held %d", p.patches, p.fullPushes, len(p.held))
	}
}

// TestEngine_QDNS6_FailedDeltaRetriesAsDelta: a delta that fails changes nothing known about dnsdist, so the retry sends the same delta (it is idempotent).
func TestEngine_QDNS6_FailedDeltaRetriesAsDelta(t *testing.T) {
	r, p := newPatchRig(t)
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.settle(t)
	p.patchFail = true
	r.commit(t, "pc2", "192.168.17.6", "aa")
	r.clk.Advance(2 * time.Second)
	_ = r.e.Tick(context.Background()) // the push fails: Tick reports it
	if p.patches != 1 || !r.e.Status().ReloadPending {
		t.Fatalf("patches %d pending %v", p.patches, r.e.Status().ReloadPending)
	}
	p.patchFail = false
	r.settle(t)
	if p.patches != 2 || len(p.lastPuts) != 1 || p.lastPuts[0].Name != "pc2.office.example.net." || p.fullPushes != 1 || r.e.Status().ReloadPending {
		t.Fatalf("patches %d puts %+v full %d", p.patches, p.lastPuts, p.fullPushes)
	}
}

// TestEngine_QDNS6_KickAfterDeltasPushesWhole: after a kick (dnsdist restarted) the next push is the whole table although only deltas were sent before.
func TestEngine_QDNS6_KickAfterDeltasPushesWhole(t *testing.T) {
	r, p := newPatchRig(t)
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.settle(t)
	r.commit(t, "pc2", "192.168.17.6", "aa")
	r.settle(t)
	if p.patches != 1 {
		t.Fatalf("patches %d", p.patches)
	}
	r.e.Kick()
	r.settle(t)
	if p.fullPushes != 2 || p.patches != 1 {
		t.Fatalf("after a kick: full %d patches %d", p.fullPushes, p.patches)
	}
}

// TestDnsdistReloader_QDNS6_PatchCommand: one console call with the puts and the dels; the count comes from the answer; an error answer is a failure.
func TestDnsdistReloader_QDNS6_PatchCommand(t *testing.T) {
	var cmd string
	rl := &DnsdistReloader{Client: "/etc/dmz/dns-client.lua", Run: func(_ context.Context, argv ...string) (string, error) {
		cmd = argv[len(argv)-1]
		return "patched: 7 entries live, 6 lease names\n", nil
	}}
	n, err := rl.Patch(context.Background(), []leasezones.Name{{Name: "a.iso1.test.", IP: "192.168.17.5"}}, []string{"b.iso1.test.", "c.iso1.test."})
	if err != nil || n != 7 {
		t.Fatalf("%d %v", n, err)
	}
	if want := `dmzLeasesPatch({["a.iso1.test."]={a={"192.168.17.5"}},},{"b.iso1.test.","c.iso1.test.",})`; cmd != want {
		t.Fatalf("command %s", cmd)
	}
	bad := &DnsdistReloader{Run: func(context.Context, ...string) (string, error) { return "error: no table was pushed yet\n", nil }}
	if _, err := bad.Patch(context.Background(), nil, nil); err == nil {
		t.Fatal("an error answer is accepted")
	}
}

// TestEngine_QDNS6_NoPeriodicWork: by default the engine does nothing on a clock when nothing happens: a day later no Kea is read, nothing is due (Q-DNS-6 step 5; the fallback is EnablePolling).
func TestEngine_QDNS6_NoPeriodicWork(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.commit(t, "pc1", "192.168.17.5", "aa")
	r.clk.Advance(2 * time.Second)
	r.e.Tick(ctx)
	reads, counts := r.kea.reads, r.kea.counts
	r.clk.Advance(24 * time.Hour)
	// the one thing that is due is the lease's own expiry (R-DNSN-2 rule 2: a one-shot timer, not periodic work, and it reads nothing from Kea); once the rebuild for it
	// has run, with the ledger empty, nothing is due
	r.e.Tick(ctx)
	r.clk.Advance(10 * time.Second)
	r.e.Tick(ctx)
	if d := r.e.NextDue(); !d.IsZero() {
		t.Fatalf("something is due with no event: %v", d)
	}
	r.e.Tick(ctx)
	if r.kea.reads != reads || r.kea.counts != counts {
		t.Fatalf("a day of nothing read Kea: reads %d->%d, counts %d->%d", reads, r.kea.reads, counts, r.kea.counts)
	}
}
