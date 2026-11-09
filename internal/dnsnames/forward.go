// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Forwarder (R-DNSN-9) hands the lease events of this node's own Kea hook to the HA peer (Q-DNS-6): it posts them to the local API's unix socket
// (POST /v1/dns/forward), which holds the peer's address, certificate pin and token and sends them on to the peer's POST /v1/dns/events. It is
// fire-and-forget: an event is idempotent (a put or delete by address), a lost one is repaired by the next reconcile (start, VRRP or Kea state change,
// the count check, the operator), and nothing is queued without a bound, so a peer that is down costs a few events, not memory.
type Forwarder struct {
	Socket  string                           // the dmzd API's unix socket
	Enabled func() bool                      // false: there is no peer; events are dropped without a call
	Logf    func(format string, args ...any) // nil: silent
	Window  time.Duration                    // how long a batch waits for more events (default 100 ms)

	once    sync.Once
	ch      chan Event
	mu      sync.Mutex
	dropped int
	lastLog time.Time
	client  *http.Client
}

const forwardQueue = 256

func (f *Forwarder) init() {
	f.once.Do(func() {
		f.ch = make(chan Event, forwardQueue)
		f.client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", f.Socket)
			},
			DisableKeepAlives: true,
		}}
		if f.Window <= 0 {
			f.Window = 100 * time.Millisecond
		}
	})
}

// Add queues the events; a full queue drops the newest (counted and logged, at most once a minute).
func (f *Forwarder) Add(evs []Event) {
	f.init()
	if f.Enabled != nil && !f.Enabled() {
		return
	}
	for _, ev := range evs {
		select {
		case f.ch <- ev:
		default:
			f.mu.Lock()
			f.dropped++
			f.mu.Unlock()
		}
	}
}

// Run sends batches until ctx ends. It waits on the queue: no timer runs while there is nothing to send.
func (f *Forwarder) Run(ctx context.Context) {
	f.init()
	for {
		var batch []Event
		select {
		case <-ctx.Done():
			return
		case ev := <-f.ch:
			batch = append(batch, ev)
		}
		timer := time.NewTimer(f.Window)
	collect:
		for len(batch) < 64 {
			select {
			case ev := <-f.ch:
				batch = append(batch, ev)
			case <-timer.C:
				break collect
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
		timer.Stop()
		if err := f.send(ctx, batch); err != nil {
			f.note(fmt.Sprintf("forwarding %d lease events to the peer failed: %v", len(batch), err))
		}
	}
}

func (f *Forwarder) send(ctx context.Context, evs []Event) error {
	b, _ := json.Marshal(map[string]any{"events": evs})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://dmzd/v1/dns/forward", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the API answered %d: %s", resp.StatusCode, string(bytes.TrimSpace(out)))
	}
	return nil
}

// note logs at most once a minute, with the number of events dropped meanwhile.
func (f *Forwarder) note(msg string) {
	if f.Logf == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.lastLog) < time.Minute {
		return
	}
	f.lastLog = time.Now()
	if f.dropped > 0 {
		msg += fmt.Sprintf(" (%d events dropped as the queue was full)", f.dropped)
		f.dropped = 0
	}
	f.Logf("%s", msg)
}
