// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// AsyncLogf returns a Logf that never blocks its caller (R-DNSN-4, report-70). The engine logs every hook event while it holds its lock; the daemon's
// stderr is a journald stream, and in a DHCP storm Kea's own lines kept journald 21 s behind (rig run 903): every write blocked, the lock with it, and
// the names came 21 s after the leases (K2.lag). Lines go through a queue of size lines to one writer; a line that finds the queue full is counted and
// dropped, and the writer reports the count once it catches up. stop drains what is queued and returns when the writer is done.
func AsyncLogf(w io.Writer, size int) (logf func(string, ...any), stop func()) {
	if size < 1 {
		size = 1
	}
	q := make(chan string, size)
	var dropped atomic.Int64
	var closed atomic.Bool
	var mu sync.RWMutex // held for reading by senders, for writing by stop: no send on a closed channel
	done := make(chan struct{})
	go func() {
		defer close(done)
		for line := range q {
			io.WriteString(w, line)
			if n := dropped.Swap(0); n > 0 {
				fmt.Fprintf(w, "log: %d line(s) dropped: the journal was slower than the events (R-DNSN-4 never waits on a log line)\n", n)
			}
		}
		if n := dropped.Swap(0); n > 0 {
			fmt.Fprintf(w, "log: %d line(s) dropped: the journal was slower than the events (R-DNSN-4 never waits on a log line)\n", n)
		}
	}()
	logf = func(f string, a ...any) {
		line := fmt.Sprintf(f, a...) + "\n"
		mu.RLock()
		defer mu.RUnlock()
		if closed.Load() {
			return
		}
		select {
		case q <- line:
		default:
			dropped.Add(1)
		}
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			mu.Lock()
			closed.Store(true)
			close(q)
			mu.Unlock()
			<-done
		})
	}
	return logf, stop
}
