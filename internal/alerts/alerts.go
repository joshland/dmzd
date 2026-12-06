// SPDX-License-Identifier: GPL-2.0-only

// Package alerts is the alert engine (R-ALERT-1 to 7; R-ALERT-3: every id raised here has its catalogue row, docs/admin/ALERT-CATALOGUE.md): conditions seen in a metrics snapshot become alerts with an id, a class (defect or problem), a severity
// and a state. A problem fires after its condition has held for its `for` time and resolves after it has been clear as long (A-4); a defect fires at once and
// stays until an operator acknowledges it (A-3).
package alerts

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// Class is defect or problem (R-ALERT-1, R-ALERT-2).
type Class string

// The classes.
const (
	Defect  Class = "defect"
	Problem Class = "problem"
)

// Cond is a condition that holds now.
type Cond struct {
	ID       string // AL-<AREA>-<n>
	Subject  string
	Class    Class
	Severity string // critical | warning | info
	Reason   string
	Req      string // the requirement the alert guards
	For      time.Duration
}

// Rule looks at the current snapshot (and the previous one) and returns the conditions that hold.
type Rule func(cur, prev *metrics.Snapshot) []Cond

// Alert is the state of one alert.
type Alert struct {
	ID        string    `json:"id"`
	Subject   string    `json:"subject"`
	Class     Class     `json:"class"`
	Severity  string    `json:"severity"`
	State     string    `json:"state"` // firing | resolved
	Reason    string    `json:"reason"`
	Req       string    `json:"req,omitempty"`
	Node      string    `json:"node,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Count     int       `json:"count"`
	Acked     bool      `json:"acked"`
}

type entry struct {
	Alert
	since      time.Time // the condition has held since (pending or firing)
	clearSince time.Time // it has been clear since
	firing     bool
	needFor    time.Duration
}

// Engine keeps the state between evaluations.
type Engine struct {
	Rules []Rule
	Node  string

	mu   sync.Mutex
	ents map[string]*entry
	prev *metrics.Snapshot
}

func key(id, subject string) string { return id + "|" + subject }

// SetRules replaces the rules (the configuration changed).
func (e *Engine) SetRules(r []Rule) {
	e.mu.Lock()
	e.Rules = r
	e.mu.Unlock()
}

// Eval evaluates the rules on a snapshot and moves every alert to its new state.
func (e *Engine) Eval(cur *metrics.Snapshot) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ents == nil {
		e.ents = map[string]*entry{}
	}
	now := cur.Time
	seen := map[string]bool{}
	for _, r := range e.Rules {
		for _, c := range r(cur, e.prev) {
			k := key(c.ID, c.Subject)
			seen[k] = true
			en := e.ents[k]
			if en == nil || (!en.firing && en.State == "resolved") {
				en = &entry{Alert: Alert{ID: c.ID, Subject: c.Subject, Class: c.Class, Severity: c.Severity, Req: c.Req, Node: e.Node, State: "pending", Count: countOf(en)}, since: now}
				e.ents[k] = en
			}
			en.Reason, en.Severity, en.needFor, en.LastSeen, en.clearSince = c.Reason, c.Severity, c.For, now, time.Time{}
			if !en.firing && (c.Class == Defect || now.Sub(en.since) >= c.For) {
				en.firing, en.State, en.Count, en.FirstSeen, en.Acked = true, "firing", en.Count+1, now, false
			}
		}
	}
	for k, en := range e.ents {
		if seen[k] {
			continue
		}
		switch {
		case !en.firing && en.State == "pending":
			delete(e.ents, k) // it never fired
		case en.firing && en.Class == Defect:
			if en.Acked {
				en.firing, en.State = false, "resolved" // a defect clears only when acknowledged, and then only once the condition is gone
			}
		case en.firing:
			if en.clearSince.IsZero() {
				en.clearSince = now
			}
			if now.Sub(en.clearSince) >= en.needFor {
				en.firing, en.State = false, "resolved"
			}
		}
	}
	e.prev = cur
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	}
	return 2
}

func countOf(en *entry) int {
	if en == nil {
		return 0
	}
	return en.Count
}

// List returns the alerts, firing ones first; all includes the resolved ones.
func (e *Engine) List(all bool) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []Alert{}
	for _, en := range e.ents {
		if en.State == "pending" || (!all && !en.firing) {
			continue
		}
		out = append(out, en.Alert)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.State == "firing") != (b.State == "firing") {
			return a.State == "firing"
		}
		if a.Severity != b.Severity {
			return sevRank(a.Severity) < sevRank(b.Severity)
		}
		return a.ID+a.Subject < b.ID+b.Subject
	})
	return out
}

// Ack acknowledges an alert (A-3): a defect may then resolve once its condition is gone; a problem stays on the page but is no longer pushed.
func (e *Engine) Ack(id, subject string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	en := e.ents[key(id, subject)]
	if en == nil || !en.firing {
		return fmt.Errorf("no firing alert %s (%s)", id, subject)
	}
	en.Acked = true
	return nil
}

// Samples are the alerts as metrics: dmz_alert_firing{id,severity,subject} 1 while firing, 0 once resolved.
func (e *Engine) Samples() []metrics.Sample {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []metrics.Sample
	for _, en := range e.ents {
		if en.State == "pending" {
			continue
		}
		v := 0.0
		if en.firing {
			v = 1
		}
		out = append(out, metrics.Sample{Name: "dmz_alert_firing", Labels: []metrics.Label{{K: "id", V: en.ID}, {K: "severity", V: en.Severity}, {K: "subject", V: en.Subject}}, Value: v})
	}
	return out
}
