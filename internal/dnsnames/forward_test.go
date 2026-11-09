// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"encoding/json"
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
	if d := r.e.NextDue(); !d.Equal(r.clk.Now().Add(100*time.Hour)) && d.Before(r.clk.Now().Add(90*time.Hour)) {
		t.Fatalf("idle next due %v", d)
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
