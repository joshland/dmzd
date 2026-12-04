// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bytes"
	"fmt"
	"math"
	"path"
	"sort"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// The guard's use of the flap damper and the role-change limiter (R-HA-25, R-HA-30, Q-HA-16, Q-HA-18).
//
// The guard keeps one damp.State per path it observes: the HA link, the peer's LAN address and every link-local heartbeat path. The machine
// reads the damped observations only; the status file and `dmzctl ha status` report raw and damped state side by side.

// DampConfig is the damper's parameters per class and the limiter's. The zero value means the defaults (DefaultDamping).
type DampConfig struct {
	Classes map[damp.Class]damp.Params
	Limiter damp.LimiterParams
}

// DefaultDamping is damp.Defaults for every class and damp.DefaultLimiter.
func DefaultDamping() DampConfig {
	c := DampConfig{Classes: map[damp.Class]damp.Params{}, Limiter: damp.DefaultLimiter()}
	for _, k := range []damp.Class{damp.ClassHeartbeat, damp.ClassHALink, damp.ClassOverlay, damp.ClassWAN} {
		c.Classes[k] = damp.Defaults(k)
	}
	return c
}

// Validate reports a parameter set that cannot work.
func (c DampConfig) Validate() error {
	for k, p := range c.Classes {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("damping class %s: %w", k, err)
		}
	}
	return c.Limiter.Validate()
}

func (c DampConfig) params(k damp.Class) damp.Params {
	if p, ok := c.Classes[k]; ok {
		return p
	}
	return damp.Defaults(k)
}

// defaultWANFall is model.DefaultWanFall (R-HA-3's keepalived fall 3), for a Config that does not set WANFall.
const defaultWANFall = 3

// wanFall is the number of consecutive missed gateway pings that make the WAN input down (Q-HA-34).
func (c Config) wanFall() int {
	if c.WANFall < 1 {
		return defaultWANFall
	}
	return c.WANFall
}

// PathIn is one raw path observation.
type PathIn struct {
	Name  string
	Class damp.Class
	Up    bool
}

type pathDamp struct {
	class damp.Class
	st    damp.State
	v     damp.View
}

// Damping is the damper and the limiter of one guard. It is not safe for concurrent use; the guard calls it under its own lock.
type Damping struct {
	cfg      DampConfig
	paths    map[string]*pathDamp
	flapping map[string]bool // AL-HA-25 raised per path
	allAlarm bool            // AL-HA-25 raised for "all paths"
	lim      damp.LimiterState
	tripped  bool      // AL-HA-30 raised
	changes  []roleChg // the role changes of this process with their cause, to tell an operator's from an automatic one (Q-HA-41)
	failSafe damp.FailSafe
}

// NewDamping starts with no paths; lim is the counter loaded from its file (zero value when none).
func NewDamping(cfg DampConfig, lim damp.LimiterState) *Damping {
	if len(cfg.Classes) == 0 && cfg.Limiter == (damp.LimiterParams{}) {
		cfg = DefaultDamping()
	}
	if cfg.Limiter == (damp.LimiterParams{}) {
		cfg.Limiter = damp.DefaultLimiter()
	}
	return &Damping{cfg: cfg, paths: map[string]*pathDamp{}, flapping: map[string]bool{}, lim: lim}
}

// SetConfig replaces the parameters (a reload); the penalties stay.
func (d *Damping) SetConfig(cfg DampConfig) { d.cfg = NewDamping(cfg, d.lim).cfg }

func clockTime(now float64) time.Time { return time.Unix(0, int64(now*1e9)) }

// Observe gives every path its event (Up or Down: one penalty per physical down, never more), steps the damper and returns the views, the
// all-paths fail-safe verdict and the alarm lines to log. A path that is no longer observed is forgotten.
func (d *Damping) Observe(now float64, in []PathIn) (map[string]damp.View, damp.FailSafe, []string) {
	t := clockTime(now)
	var events []string
	seen := map[string]bool{}
	views := make([]damp.View, 0, len(in))
	out := map[string]damp.View{}
	for _, p := range in {
		seen[p.Name] = true
		ps := d.paths[p.Name]
		if ps == nil {
			ps = &pathDamp{class: p.Class, st: damp.New(p.Up, t)}
			d.paths[p.Name] = ps
		}
		ev := damp.Down
		if p.Up {
			ev = damp.Up
		}
		var v damp.View
		ps.st, v = damp.Step(d.cfg.params(ps.class), ps.st, ev, t)
		ps.v = v
		switch {
		case v.FlapStarted:
			d.flapping[p.Name] = true
			events = append(events, fmt.Sprintf("alarm %s raised: %s is flapping (penalty %.0f, %d drops): held not-up for decisions, about %d s to reuse",
				damp.AlarmFlapping, p.Name, v.Penalty, v.Flaps, int(v.TimeToReuse.Seconds()+0.5)))
		case v.FlapEnded:
			delete(d.flapping, p.Name)
			events = append(events, fmt.Sprintf("alarm %s cleared: %s is stable again", damp.AlarmFlapping, p.Name))
		}
		if p.Class != damp.ClassOverlay && p.Class != damp.ClassWAN { // those are not heartbeat paths: the all-paths rule (rule 7) is about the peer
			views = append(views, v)
		}
		out[p.Name] = v
	}
	for name := range d.paths {
		if !seen[name] {
			delete(d.paths, name)
			delete(d.flapping, name)
		}
	}
	fs := damp.AllPathsFailSafe(views)
	switch {
	case fs.Active && fs.Alarm && !d.allAlarm:
		d.allAlarm = true
		events = append(events, fmt.Sprintf("alarm %s raised: no heartbeat path is trusted (suppressed or in hold-up): the node does not promote and keeps its role", damp.AlarmFlapping))
	case !fs.Active && d.allAlarm:
		d.allAlarm = false
		events = append(events, fmt.Sprintf("alarm %s cleared: a path is trusted again", damp.AlarmFlapping))
	}
	d.failSafe = fs
	return out, fs, events
}

// OperatorWindow is how long after an operator's action (a takeback, the maintenance flag changing) a role change counts as the operator's (Q-HA-41).
const OperatorWindow = 60.0

type roleChg struct {
	at float64
	op bool
}

// RecordRoleChange counts a role change seen at now and returns the alarm line when this change tripped the limit (R-HA-30). operator says the change
// followed an operator's action: it is counted all the same (the limit still holds), but an alarm raised only by such changes is a warning (Q-HA-41).
func (d *Damping) RecordRoleChange(now float64, operator bool) []string {
	d.changes = append(d.changes, roleChg{now, operator})
	if len(d.changes) > 64 {
		d.changes = d.changes[len(d.changes)-64:]
	}
	var trip bool
	d.lim, trip = damp.Record(d.cfg.Limiter, d.lim, clockTime(now))
	if !trip {
		return nil
	}
	d.tripped = true
	return []string{fmt.Sprintf("alarm %s raised: %d role changes within %v: this node no longer initiates takeback for %v or until `dmzctl ha rate-reset`",
		damp.AlarmRoleRate, d.cfg.Limiter.N, d.cfg.Limiter.Window, d.cfg.Limiter.Cooldown)}
}

// Refresh brings the limiter to now (old changes drop out, a finished cool-down clears) and returns whether failover may be initiated and the
// alarm-cleared line.
func (d *Damping) Refresh(now float64) (allowed bool, events []string) {
	var v damp.LimiterVerdict
	d.lim, v = damp.Check(d.cfg.Limiter, d.lim, clockTime(now))
	if d.tripped && !v.Tripped {
		d.tripped = false
		events = append(events, fmt.Sprintf("alarm %s cleared: the cool-down ended", damp.AlarmRoleRate))
	}
	return v.Allowed, events
}

// ResetLimiter is the operator's reset (R-HA-30).
func (d *Damping) ResetLimiter() []string {
	d.lim = damp.Reset()
	if d.tripped {
		d.tripped = false
		return []string{fmt.Sprintf("alarm %s cleared: reset by the operator", damp.AlarmRoleRate)}
	}
	return []string{"role-change counter reset by the operator"}
}

// Limiter is the counter, for the state file.
func (d *Damping) Limiter() damp.LimiterState { return d.lim }

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// Report is the "damping" object of the status file: raw and damped state of every path, the limiter and the alarms (R-HA-25 rule 6).
// It is nil until the first observation.
func (d *Damping) Report(now float64) any {
	if len(d.paths) == 0 {
		return nil
	}
	names := make([]string, 0, len(d.paths))
	for n := range d.paths {
		names = append(names, n)
	}
	sort.Strings(names)
	ps := make([]any, 0, len(names))
	for _, n := range names {
		p := d.paths[n]
		v := p.v
		ps = append(ps, obj{{"path", n}, {"class", string(p.class)}, {"raw", v.RawUp}, {"damped", v.DampedUp}, {"flapping", v.Flapping},
			{"penalty", round1(v.Penalty)}, {"flaps", v.Flaps}, {"time_to_reuse", round1(v.TimeToReuse.Seconds())}, {"hold_up_left", round1(v.HoldUpLeft.Seconds())}})
	}
	st, verdict := damp.Check(d.cfg.Limiter, d.lim, clockTime(now))
	lv := obj{{"changes", len(st.Changes)}, {"n", d.cfg.Limiter.N}, {"window", d.cfg.Limiter.Window.Seconds()}, {"tripped", verdict.Tripped}}
	if verdict.Tripped {
		lv = append(lv, kv{"until", float64(verdict.Until.UnixNano()) / 1e9})
	}
	alarms := []any{}
	fl := make([]string, 0, len(d.flapping))
	for n := range d.flapping {
		fl = append(fl, n)
	}
	sort.Strings(fl)
	for _, n := range fl {
		alarms = append(alarms, obj{{"id", damp.AlarmFlapping}, {"subject", n}})
	}
	if d.allAlarm {
		alarms = append(alarms, obj{{"id", damp.AlarmFlapping}, {"subject", "all paths"}})
	}
	if verdict.Tripped {
		al := obj{{"id", damp.AlarmRoleRate}, {"subject", "role changes"}}
		if d.onlyOperator(now, len(st.Changes)) {
			al = append(al, kv{"operator", true})
		}
		alarms = append(alarms, al)
	}
	return obj{{"paths", ps}, {"fail_safe", d.failSafe.Active}, {"rolerate", lv}, {"alarms", alarms}}
}

// onlyOperator is true when the n changes the limiter holds in its window are all known to this process and all followed an operator's action. A change the
// process does not know (the counter survived a restart) is an automatic one: the answer errs towards the critical alarm (Q-HA-41).
func (d *Damping) onlyOperator(now float64, n int) bool {
	if n == 0 {
		return false
	}
	seen, op := 0, 0
	for _, c := range d.changes {
		if now-c.at <= d.cfg.Limiter.Window.Seconds() {
			seen++
			if c.op {
				op++
			}
		}
	}
	return seen >= n && op == seen
}

// effective is the parameters in force: the defaults for the zero value, else the configured ones if they can work.
func (cp *DampConfig) effective() (DampConfig, error) {
	if cp == nil {
		return DefaultDamping(), nil
	}
	c := *cp
	if len(c.Classes) == 0 && c.Limiter == (damp.LimiterParams{}) {
		return DefaultDamping(), nil
	}
	if c.Limiter == (damp.LimiterParams{}) {
		c.Limiter = damp.DefaultLimiter()
	}
	if err := c.Validate(); err != nil {
		return DampConfig{}, err
	}
	return c, nil
}

// initDamping builds the damper and loads the limiter's counter (an unreadable file is a fresh counter, said in the journal).
func (g *Guard) initDamping() {
	dc, err := g.cfg.Damping.effective()
	if err != nil {
		g.Sys.Log("the damping settings are refused, the defaults apply: " + err.Error())
		dc = DefaultDamping()
	}
	var lim damp.LimiterState
	if raw, err := g.Sys.ReadFile(paths.HARoleRateFile); err == nil {
		if l, err := damp.UnmarshalLimiter(raw); err != nil {
			g.Sys.Log("ignoring the unreadable role-change counter " + paths.HARoleRateFile + ": " + err.Error())
		} else {
			lim, g.limSaved = l, raw
		}
	}
	g.damp = NewDamping(dc, lim)
	g.prevVRRP = g.vrrp() // a guard restart is not a role change
}

// dampObs turns one round of raw observations into the damped round the machine reads (R-HA-25) and counts role changes (R-HA-30). The guard
// holds g.mu. The raw o stays the truth for the status file.
func (g *Guard) dampObs(o Obs, now float64) (Obs, []string) {
	in := []PathIn{{"ha_link", damp.ClassHALink, o.haUp()}}
	if g.cfg.PeerLAN != "" { // a VIP pair may not name the peer's LAN address (R-DNSN-6): no LAN path, so nothing to damp or report
		in = append(in, PathIn{"peer_lan", damp.ClassHeartbeat, o.LANPing})
	}
	if o.Overlay != nil {
		in = append(in, PathIn{"overlay", damp.ClassOverlay, *o.Overlay})
	}
	if o.WAN != nil { // Q-HA-34: one lost echo is not a WAN failure; ha.wan_check.fall consecutive misses are, and then rule 1 acts at once
		if *o.WAN {
			g.wanMisses = 0
		} else {
			g.wanMisses++
		}
		in = append(in, PathIn{"wan", damp.ClassWAN, *o.WAN || g.wanMisses < g.cfg.wanFall()})
	}
	names := make([]string, len(o.LL))
	used := map[string]int{}
	for i, p := range o.LL {
		n := "ll:" + p.Iface
		if used[n]++; used[n] > 1 {
			n = fmt.Sprintf("%s#%d", n, used[n])
		}
		names[i] = n
		in = append(in, PathIn{n, damp.ClassHeartbeat, p.Up})
	}
	views, fs, events := g.damp.Observe(now, in)
	do := o
	if !views["ha_link"].DampedUp {
		do.Peer, do.HAPing = nil, false
	}
	if v, ok := views["peer_lan"]; ok {
		do.LANPing = v.DampedUp
	}
	if len(o.LL) > 0 {
		do.LL = append([]LLState(nil), o.LL...)
		for i := range do.LL {
			if v := views[names[i]]; do.LL[i].Up && !v.DampedUp {
				do.LL[i].Up = false
				do.LL[i].Reason = "held: flapping or in hold-up"
			}
		}
	}
	if v, ok := views["overlay"]; ok {
		up := v.DampedUp
		do.Overlay = &up
	}
	if v, ok := views["wan"]; ok {
		up := v.DampedUp
		do.WAN = &up
	}
	// a role change is this node gaining or losing the active role as keepalived reports it
	if cur := o.VRRP; cur != "" {
		if g.prevVRRP != "" && (cur == "MASTER") != (g.prevVRRP == "MASTER") {
			events = append(events, g.damp.RecordRoleChange(now, g.operatorAt > 0 && now-g.operatorAt <= OperatorWindow)...)
		}
		g.prevVRRP = cur
	}
	allowed, ev := g.damp.Refresh(now)
	events = append(events, ev...)
	g.machine.FailSafe, g.machine.NoInitiate = fs.Active, !allowed
	return do, events
}

// saveLimiter writes the counter atomically when it changed; an empty counter removes the file.
func (g *Guard) saveLimiter() {
	g.mu.Lock()
	lim := g.damp.Limiter()
	g.mu.Unlock()
	var data []byte
	if len(lim.Changes) > 0 || lim.Tripped() {
		var err error
		if data, err = lim.Marshal(); err != nil {
			g.Sys.Log("cannot encode the role-change counter: " + err.Error())
			return
		}
	}
	if bytes.Equal(data, g.limSaved) {
		return
	}
	var err error
	if data == nil {
		err = g.Sys.Remove(paths.HARoleRateFile)
	} else if err = g.Sys.MkdirAll(path.Dir(paths.HARoleRateFile)); err == nil {
		err = g.Sys.WriteAtomic(paths.HARoleRateFile, data, 0o600, "")
	}
	if err != nil {
		g.Sys.Log("cannot save " + paths.HARoleRateFile + ": " + err.Error())
		return
	}
	g.limSaved = data
}
