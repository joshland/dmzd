// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// intakeRun sends n single-event requests (one connection each, as the Kea hook does) from `clients` parallel clients through the real socket server into
// a real engine with a file ledger, and returns the events/s. Nothing may be refused or lost (R-DNSN-4, Q-DNS-10: the daemon accepts events at any rate).
func intakeRun(t *testing.T, n, clients int) float64 {
	t.Helper()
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

	var next, failed atomic.Int64
	var first atomic.Value
	var wg sync.WaitGroup
	start := time.Now()
	for c := 0; c < clients; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				ev := Event{Event: "lease4_committed", Hostname: fmt.Sprintf("h%d", i), Address: fmt.Sprintf("10.%d.%d.%d", 1+i/65536, i/256%256, i%256), MAC: "02:00:00:00:00:01", CLTT: r.clk.Now().Unix(), ValidLft: 3600}
				if _, err := Call(sock, Request{Cmd: "event", Events: []Event{ev}}, 20*time.Second); err != nil { // not SendHook's 2 s: CI runs four jobs on four CPUs and a starved goroutine is not a refusal (run 590: 32 of 20000 timed out)
					failed.Add(1)
					first.CompareAndSwap(nil, err.Error())
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(start)
	if f := failed.Load(); f != 0 {
		t.Fatalf("%d of %d events refused or failed, first: %v", f, n, first.Load())
	}
	if got := r.e.ledger.Len(); got != n {
		t.Fatalf("ledger holds %d of %d events", got, n)
	}
	return float64(n) / el.Seconds()
}

func TestIntake_RDNSN4_AcceptsAnyRate(t *testing.T) {
	if testing.Short() {
		t.Skip("20000-event intake test")
	}
	rate := intakeRun(t, 20000, 32)
	t.Logf("intake: 20000 events from 32 clients, %.0f events/s", rate)
	floor := 2000.0 // generous floor: the Go child of the hook cannot start faster than this, so the daemon is never the limit
	if raceOn {
		floor = 500 // the race detector slows the intake several times, and CI runs four jobs on four CPUs (run 567: 1377 events/s); a regression is far below this
	}
	if rate < floor {
		t.Fatalf("intake rate %.0f events/s is below the floor of %.0f", rate, floor)
	}
}
