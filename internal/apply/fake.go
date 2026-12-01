// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"regexp"
	"strings"
	"sync"
)

// FakeRunner records every command and answers from rules. It is the Runner of the engine's tests (and of dry runs in other packages).
type FakeRunner struct {
	Log   []string // each command as a string, in order
	Rules []FakeRule
	// Default is the answer when no rule matches (exit 0, no output).
	Default Result
	mu      sync.Mutex // Run may be called from several goroutines (the daemon's background probes beside an alert rule)
}

// FakeRule answers commands whose text matches Match (a regular expression). Answers are used in order, the last one repeating. A rule
// added later takes precedence over an earlier one.
type FakeRule struct {
	Match   *regexp.Regexp
	Answers []Result
	Fn      func() Result // when set, it answers instead of Answers (a state the test changes while the command runs)
	used    int
}

// On adds a rule: commands matching the pattern get these answers in turn (the last repeats).
func (f *FakeRunner) On(pattern string, answers ...Result) {
	f.Rules = append(f.Rules, FakeRule{Match: regexp.MustCompile(pattern), Answers: answers})
}

// OnFunc adds a rule whose answer is computed at each call.
func (f *FakeRunner) OnFunc(pattern string, fn func() Result) {
	f.Rules = append(f.Rules, FakeRule{Match: regexp.MustCompile(pattern), Fn: fn})
}

func (f *FakeRunner) Run(_ context.Context, c Cmd) Result {
	s := c.String()
	f.mu.Lock()
	f.Log = append(f.Log, s)
	for i := len(f.Rules) - 1; i >= 0; i-- { // the rule added last wins
		r := &f.Rules[i]
		if !r.Match.MatchString(s) {
			continue
		}
		if r.Fn != nil {
			fn := r.Fn
			f.mu.Unlock()
			return fn()
		}
		k := r.used
		if k >= len(r.Answers) {
			k = len(r.Answers) - 1
		}
		r.used++
		a := r.Answers[k]
		f.mu.Unlock()
		return a
	}
	f.mu.Unlock()
	return f.Default
}

// Ran lists the logged commands that contain sub.
func (f *FakeRunner) Ran(sub string) []string {
	var out []string
	for _, l := range f.Log {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

// Index is the position of the first logged command containing sub, or -1.
func (f *FakeRunner) Index(sub string) int {
	for i, l := range f.Log {
		if strings.Contains(l, sub) {
			return i
		}
	}
	return -1
}
