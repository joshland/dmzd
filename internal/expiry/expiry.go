// SPDX-License-Identifier: GPL-2.0-only

// Package expiry keeps the deadlines of runtime switches (R-CLI-38, Q-APPLY-11): `monitor on --for 2h`, `dns override host add --for 30m`. A deadline is a record
// in one JSON file under the state directory, so it survives a restart of the daemon and a reboot; the daemon looks at it every half minute and has dmzctl
// revert what is due (`dmzctl expire run`).
package expiry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Kinds of switch that can expire.
const (
	Monitor = "monitor"  // `monitor on`: the target is "monitor"
	DNSHost = "dns-host" // a host override: the target is the name
	DNSZone = "dns-zone" // a zone override: the target is the zone
)

// MaxFor is the longest expiry accepted: a switch that has to stay longer is a configuration change.
const MaxFor = 30 * 24 * time.Hour

// Entry is one pending expiry.
type Entry struct {
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Set      time.Time `json:"set"`
	Deadline time.Time `json:"deadline"`
}

// ParseFor reads a --for value: a whole number and m, h or d (R-CLI-38).
func ParseFor(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return 0, fmt.Errorf("--for %q: want a number and m, h or d (30m, 2h, 1d)", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("--for %q: want a positive whole number and m, h or d (30m, 2h, 1d)", s)
	}
	var unit time.Duration
	switch s[len(s)-1] {
	case 'm':
		unit = time.Minute
	case 'h':
		unit = time.Hour
	case 'd':
		unit = 24 * time.Hour
	default:
		return 0, fmt.Errorf("--for %q: the unit is m, h or d (30m, 2h, 1d)", s)
	}
	if time.Duration(n) > MaxFor/unit {
		return 0, fmt.Errorf("--for %q: at most 30d; a switch that stays longer belongs in gateway.yml", s)
	}
	return time.Duration(n) * unit, nil
}

// Store is the expiry file.
type Store struct{ Path string }

// mutate runs f on the entries under an exclusive lock and writes the result when f says it changed them.
func (s *Store) mutate(f func([]Entry) ([]Entry, bool)) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	lk, err := os.OpenFile(s.Path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lk.Close()
	if err := syscall.Flock(int(lk.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lk.Fd()), syscall.LOCK_UN) //nolint:errcheck
	cur, err := s.read()
	if err != nil {
		return err
	}
	next, changed := f(cur)
	if !changed {
		return nil
	}
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

func (s *Store) read() ([]Entry, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l []Entry
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	return l, nil
}

// List is every pending expiry, soonest first.
func (s *Store) List() ([]Entry, error) {
	l, err := s.read()
	sort.Slice(l, func(i, j int) bool { return l[i].Deadline.Before(l[j].Deadline) })
	return l, err
}

// Find is the pending expiry of a switch.
func (s *Store) Find(kind, target string) (Entry, bool) {
	l, _ := s.read()
	for _, e := range l {
		if e.Kind == kind && e.Target == target {
			return e, true
		}
	}
	return Entry{}, false
}

// Set records (or moves) the expiry of a switch.
func (s *Store) Set(kind, target string, now time.Time, d time.Duration) (Entry, error) {
	e := Entry{Kind: kind, Target: target, Set: now.UTC(), Deadline: now.Add(d).UTC()}
	return e, s.mutate(func(l []Entry) ([]Entry, bool) {
		for i := range l {
			if l[i].Kind == kind && l[i].Target == target {
				l[i] = e
				return l, true
			}
		}
		return append(l, e), true
	})
}

// Cancel drops the expiry of a switch (the admin changed it again, or made it permanent); it reports whether there was one.
func (s *Store) Cancel(kind, target string) (bool, error) {
	if _, err := os.Stat(s.Path); errors.Is(err, fs.ErrNotExist) { // nothing was ever recorded: touch nothing (no directory, no lock file)
		return false, nil
	}
	found := false
	err := s.mutate(func(l []Entry) ([]Entry, bool) {
		var keep []Entry
		for _, e := range l {
			if e.Kind == kind && e.Target == target {
				found = true
				continue
			}
			keep = append(keep, e)
		}
		return keep, found
	})
	return found, err
}

// Due is every expiry whose deadline has passed.
func (s *Store) Due(now time.Time) []Entry {
	l, _ := s.List()
	var out []Entry
	for _, e := range l {
		if !e.Deadline.After(now) {
			out = append(out, e)
		}
	}
	return out
}

// Left is the text shown next to a switch: "expires in 1h 59m (at 2026-11-16T20:00:00Z)".
func Left(e Entry, now time.Time) string {
	d := e.Deadline.Sub(now).Round(time.Minute)
	if d <= 0 {
		return "expiry due now (" + e.Deadline.Format(time.RFC3339) + ")"
	}
	h, m := int(d.Hours()), int(d.Minutes())%60
	switch {
	case h >= 24:
		return fmt.Sprintf("expires in %dd %dh (%s)", h/24, h%24, e.Deadline.Format(time.RFC3339))
	case h > 0:
		return fmt.Sprintf("expires in %dh %dm (%s)", h, m, e.Deadline.Format(time.RFC3339))
	}
	return fmt.Sprintf("expires in %dm (%s)", m, e.Deadline.Format(time.RFC3339))
}
