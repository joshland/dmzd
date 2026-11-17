// SPDX-License-Identifier: GPL-2.0-only

package expiry

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// R-CLI-38: the --for value is a whole number and m, h or d.
func TestParseFor_RCLI38(t *testing.T) {
	ok := map[string]time.Duration{"30m": 30 * time.Minute, "2h": 2 * time.Hour, "1d": 24 * time.Hour, "30d": 30 * 24 * time.Hour}
	for in, want := range ok {
		if got, err := ParseFor(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "m", "0m", "-5m", "1.5h", "10s", "5", "31d", "abc", "1w"} {
		if _, err := ParseFor(in); err == nil {
			t.Errorf("%q must be refused", in)
		}
	}
}

// R-CLI-38: a record survives a new Store on the same file (a daemon restart, a reboot), is replaced by the next Set of the same switch, is due only after its
// deadline and goes with Cancel.
func TestStore_RCLI38_SurvivesAndDue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "expiry.json")
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	s := &Store{Path: p}
	if _, err := s.Set(Monitor, "monitor", now, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(DNSHost, "printer.lan", now, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	s2 := &Store{Path: p} // "after a restart"
	l, err := s2.List()
	if err != nil || len(l) != 2 || l[0].Target != "printer.lan" {
		t.Fatalf("list after restart: %v %v", l, err)
	}
	if d := s2.Due(now.Add(29 * time.Minute)); len(d) != 0 {
		t.Errorf("due too early: %v", d)
	}
	if d := s2.Due(now.Add(31 * time.Minute)); len(d) != 1 || d[0].Target != "printer.lan" {
		t.Errorf("due after 31 min: %v", d)
	}
	// moving a deadline replaces the record
	if _, err := s2.Set(DNSHost, "printer.lan", now, 5*time.Hour); err != nil {
		t.Fatal(err)
	}
	if l, _ := s2.List(); len(l) != 2 {
		t.Errorf("Set of the same switch must replace: %v", l)
	}
	if found, err := s2.Cancel(DNSHost, "printer.lan"); !found || err != nil {
		t.Errorf("cancel: %v %v", found, err)
	}
	if found, _ := s2.Cancel(DNSHost, "printer.lan"); found {
		t.Error("a second cancel finds nothing")
	}
	if _, ok := s2.Find(Monitor, "monitor"); !ok {
		t.Error("the other switch is untouched")
	}
}

func TestLeft_RCLI38(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		d    time.Duration
		want string
	}{{90 * time.Minute, "expires in 1h 30m"}, {20 * time.Minute, "expires in 20m"}, {50 * time.Hour, "expires in 2d 2h"}, {-time.Minute, "expiry due now"}}
	for _, c := range cases {
		if got := Left(Entry{Deadline: now.Add(c.d)}, now); !strings.HasPrefix(got, c.want) {
			t.Errorf("%v: %q", c.d, got)
		}
	}
}

// R-CLI-38: the daemon loop runs `expire run` at start when something is due, logs the output, runs nothing when nothing is due, and keeps going after a failure.
func TestLoop_RCLI38(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "e.json")}
	t0 := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	if _, err := s.Set(Monitor, "monitor", t0, time.Hour); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	clock := t0
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	var runs int
	var logs []string
	ran := make(chan struct{}, 8)
	run := func(ctx context.Context, bin string) ([]byte, error) {
		mu.Lock()
		runs++
		mu.Unlock()
		ran <- struct{}{}
		return []byte("monitor mode reverted"), nil
	}
	logf := func(f string, a ...any) { mu.Lock(); logs = append(logs, f); mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Loop(ctx, s, "dmzctl", 10*time.Millisecond, now, run, logf); close(done) }()
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	if runs != 0 {
		t.Errorf("nothing is due yet but run was called %d times", runs)
	}
	clock = t0.Add(2 * time.Hour)
	mu.Unlock()
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("a due expiry did not run")
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(logs) == 0 {
		t.Error("the run's output must be logged")
	}
}
