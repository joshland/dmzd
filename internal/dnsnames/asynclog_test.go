// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// gateWriter blocks every Write until open is closed: a journald stream that is far behind (rig run 903).
type gateWriter struct {
	open chan struct{}
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (g *gateWriter) Write(p []byte) (int, error) {
	<-g.open
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

func TestAsyncLogf_RDNSN4_ABlockedJournalNeverBlocksTheEngine(t *testing.T) {
	cases := []struct {
		name  string
		size  int
		lines int
	}{
		{"storm larger than the queue", 16, 2000},
		{"fits the queue", 64, 10},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &gateWriter{open: make(chan struct{})}
			logf, stop := AsyncLogf(g, tc.size)
			start := time.Now()
			for i := 0; i < tc.lines; i++ {
				logf("hook event lease4_select: address 192.168.19.%d", i)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("%d log calls took %s with the writer blocked: the caller waited on the journal", tc.lines, d)
			}
			close(g.open)
			stop()
			out := g.buf.String()
			if !strings.HasPrefix(out, "hook event lease4_select: address 192.168.19.0\n") {
				t.Fatalf("the first line is not the first event: %q", firstLine(out))
			}
			written := strings.Count(out, "hook event ")
			dropped := tc.lines - written
			if tc.lines <= tc.size {
				if dropped != 0 || strings.Contains(out, "dropped") {
					t.Fatalf("nothing should be dropped: wrote %d of %d\n%s", written, tc.lines, out)
				}
				return
			}
			if dropped <= 0 {
				t.Fatalf("a queue of %d took all %d lines", tc.size, tc.lines)
			}
			if !strings.Contains(out, "line(s) dropped") {
				t.Fatalf("the drop is not reported:\n%s", out)
			}
			var sum int
			for _, ln := range strings.Split(out, "\n") {
				var n int
				if _, err := fmt.Sscanf(ln, "log: %d line(s) dropped", &n); err == nil {
					sum += n
				}
			}
			if sum != dropped {
				t.Fatalf("reported %d dropped lines, %d were dropped", sum, dropped)
			}
		})
	}
}

func TestAsyncLogf_RDNSN4_LogAfterStopIsIgnored(t *testing.T) {
	var b bytes.Buffer
	logf, stop := AsyncLogf(&b, 4)
	logf("one")
	stop()
	logf("two") // must neither panic nor write
	stop()      // twice is fine
	if b.String() != "one\n" {
		t.Fatalf("got %q", b.String())
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
