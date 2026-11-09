// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"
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
