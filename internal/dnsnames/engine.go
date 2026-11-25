// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
)

// Clock is the time source; tests inject a fake one so nothing sleeps.
type Clock interface{ Now() time.Time }

// KeaReader is the local Kea as the engine sees it.
type KeaReader interface {
	// Leases is every lease Kea has (lease4-get-all).
	Leases(ctx context.Context) ([]leasezones.Lease, error)
	// Assigned is Kea's own count of assigned addresses (statistic-get), the cheap drift check of R-DNSN-4.
	Assigned(ctx context.Context) (int, error)
	// HAState is the local HA state ("hot-standby", "partner-down", ...), "" when Kea has no HA hook.
	HAState(ctx context.Context) (string, error)
}

// Reloader makes dnsdist re-read /etc/dmz/dns-leases.lua.
type Reloader interface {
	Reload(ctx context.Context) error
}

// Patcher is the optional delta of a Pusher: the names that changed in one call (Q-DNS-6). It answers how many entries dnsdist holds afterwards; the engine
// compares that with the table it expects and pushes the whole table again on a mismatch (dnsdist lost it: a restart nobody kicked).
type Patcher interface {
	Patch(ctx context.Context, puts []leasezones.Name, dels []string) (int, error)
}

// patchMax is the most changes sent as a delta; more is cheaper as a whole table.
const patchMax = 600

// Pusher hands the whole name table to dnsdist over its console (Q-DNS-6): no file, no reload of the data file. Used when Config.Live is set and the
// Reloader also implements it.
type Pusher interface {
	Push(ctx context.Context, names []leasezones.Name) error
}

// Config of the engine. A zero field takes the default.
type Config struct {
	Node         string        // fw-a or fw-b: the source of records this node's Kea granted
	LuaFile      string        // /etc/dmz/dns-leases.lua
	Live         bool          // push the table to dnsdist (Q-DNS-6) instead of writing LuaFile and reloading; needs a Reloader that is also a Pusher
	Debounce     time.Duration // hook events are coalesced until this long after the LAST change (trailing, R-DNSN-4); default 1.5 s
	MaxWait      time.Duration // ... but never later than this after the FIRST change of the window, so a steady stream cannot starve the rebuild; default 10 s
	Poll         bool          // the FALLBACK (default off, Q-DNS-6): run the drift check every CountEvery and a full reconcile every SafetyNet although nothing happened; the daemon turns it on when the lease-file watch cannot start
	SafetyNet    time.Duration // the fallback full reconcile (about 15 min; only with Poll)
	SafetyJitter time.Duration // random extra, so the nodes never run it together (default 3 min)
	CountEvery   time.Duration // the fallback drift check (default 10 s; only with Poll); the lease-file watch schedules the same check after a change
	EmptyConfirm time.Duration // an empty Kea must stay empty this long before it wipes names (default 60 s; 0 disables the guard)
	Grace        time.Duration // added to a lease's expiry
	DefaultTTL   time.Duration // for an event without a lease time (default 1 h)
	BackoffMin   time.Duration // reload retry (default 1 s)
	BackoffMax   time.Duration // (default 60 s)
	Static       []Record      // static records (shared overrides, reservations); they win every collision
	Jitter       func(max time.Duration) time.Duration
	Logf         func(format string, args ...any)
}

func (c *Config) defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	set(&c.Debounce, 1500*time.Millisecond)
	set(&c.MaxWait, 10*time.Second)
	set(&c.SafetyNet, 15*time.Minute)
	set(&c.SafetyJitter, 3*time.Minute)
	set(&c.CountEvery, 10*time.Second)
	set(&c.EmptyConfirm, 60*time.Second)
	set(&c.DefaultTTL, time.Hour)
	set(&c.BackoffMin, time.Second)
	set(&c.BackoffMax, 60*time.Second)
	if c.Node == "" {
		c.Node = SourceFwA
	}
	if c.Jitter == nil {
		c.Jitter = func(max time.Duration) time.Duration { return 0 }
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// Event is one lease event from the Kea hook (docs/contracts/lease-event.md). Removal events delete by address, so a stale release is harmless.
type Event struct {
	Event    string `json:"event"` // lease4_committed, leases4_committed, lease4_renew, lease4_release, lease4_expire, lease4_decline, lease4_recover
	Hostname string `json:"hostname,omitempty"`
	Address  string `json:"address"`
	MAC      string `json:"mac,omitempty"`
	CLTT     int64  `json:"cltt,omitempty"`
	ValidLft int64  `json:"valid_lft,omitempty"`
	State    int    `json:"state,omitempty"`
}

// Removal is a release, expire, decline or recover.
func (e Event) Removal() bool {
	switch e.Event {
	case "lease4_release", "lease4_expire", "lease4_decline", "lease4_recover":
		return true
	}
	return false
}

// Status is what `dmzctl dns status` shows.
type Status struct {
	Node            string `json:"node"`
	TableHash       string `json:"table_hash"`
	Names           int    `json:"names"`
	Records         int    `json:"records"`
	Active          int    `json:"active"`
	Superseded      int    `json:"superseded"`
	KeaUp           bool   `json:"kea_up"`
	LastReconcile   int64  `json:"last_reconcile"`
	LastReason      string `json:"last_reconcile_reason"`
	Reconciles      int    `json:"reconciles"`
	EmptyHeld       int    `json:"empty_held"`
	Reloads         int    `json:"reloads"`
	ReloadFailures  int    `json:"reload_failures"`
	ReloadPending   bool   `json:"reload_pending"`
	LedgerRecovered int    `json:"ledger_recovered"`
}

// Row is one name of the table with its source (for `dmzctl dns leases`).
type Row struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Zone    string `json:"zone"`
	MAC     string `json:"mac,omitempty"`
	Source  string `json:"source"`
	Seen    int64  `json:"seen"`
	Expires int64  `json:"expires"`
}

// Engine is the daemon's logic: no goroutines and no sleeping of its own. Event feeds the hook, Reconcile reads Kea, Tick does whatever is due at the
// clock's time. All methods are safe for concurrent use.
type Engine struct {
	mu          sync.Mutex
	cfg         Config
	clk         Clock
	kea         KeaReader
	rl          Reloader
	pl          Pusher            // set when Live: the table goes to dnsdist over the console
	fwd         func([]Event)     // see SetForward
	lastBuild   time.Time         // when the last build ran (scheduleSpacedRebuild)
	spaced      []time.Time       // the last two count-mismatch reconciles that asked for a spaced rebuild (a burst is three within 3 x Debounce)
	cntDue      time.Time         // a count check is due (the lease-file watch asked for one)
	wake        chan struct{}     // poked when a due time may have moved earlier: the daemon loop recomputes its timer
	pushedNames map[string]string // name -> address: what dnsdist holds after the last successful push
	pushed      bool              // the table was pushed at least once since the start (the first build always pushes: dnsdist may have restarted)
	ledger      *Ledger
	zt          *leasezones.Table

	rebuildDue time.Time // zero: nothing pending
	expiryDue  time.Time // the earliest expiry of a ledger record (R-DNSN-2 rule 2): when it passes the table is rebuilt, with or without a Kea event; zero: no record
	winStart   time.Time // the first change of the open debounce window (zero: none); only an event-armed window slides, a retry or an immediate rebuild does not
	lastHash   string    // hash of the table the file on disk was written from
	fileHash   string    // hash of the file's bytes (to skip a write that changes nothing)
	table      Result
	tableHash  string
	lastSeen   [2]int // the last (ledger, Kea) counts the count check logged

	needReload bool
	retryAt    time.Time
	backoff    time.Duration

	nextSafety time.Time
	nextCount  time.Time
	haState    string
	lastMis    [2]int // the drift pair that already caused a reconcile
	guard      emptyGuard
	confirmAt  time.Time

	logged map[string]int64
	st     Status
}

// New opens the engine on a ledger and a zone table.
func New(cfg Config, clk Clock, kea KeaReader, rl Reloader, ledger *Ledger, zt *leasezones.Table) *Engine {
	cfg.defaults()
	e := &Engine{cfg: cfg, clk: clk, kea: kea, rl: rl, ledger: ledger, zt: zt, logged: map[string]int64{}, wake: make(chan struct{}, 1)}
	now := clk.Now()
	if cfg.Poll {
		e.nextSafety = now.Add(cfg.SafetyNet + cfg.Jitter(cfg.SafetyJitter))
		e.nextCount = now.Add(cfg.CountEvery)
	}
	e.st.Node = cfg.Node
	e.st.LedgerRecovered = ledger.Recovered
	e.refresh(now)
	if p, ok := rl.(Pusher); ok && cfg.Live {
		e.pl = p
	} else if b, err := os.ReadFile(cfg.LuaFile); err == nil {
		e.fileHash = bytesHash(b)
	}
	return e
}

func bytesHash(b []byte) string { return Hash([]leasezones.Name{{Name: string(b)}}) }

// Woken is poked (non-blocking, coalesced) whenever a due time may have moved earlier; the daemon loop then recomputes its timer instead of ticking.
func (e *Engine) Woken() <-chan struct{} { return e.wake }

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// NextDue is the earliest time Tick has something to do (the zero time: nothing is scheduled).
func (e *Engine) NextDue() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	var d time.Time
	min := func(t time.Time) {
		if !t.IsZero() && (d.IsZero() || t.Before(d)) {
			d = t
		}
	}
	min(e.rebuildDue)
	min(e.expiryDue)
	if e.needReload {
		min(e.retryAt)
	}
	min(e.confirmAt)
	min(e.cntDue)
	if e.cfg.Poll {
		min(e.nextSafety)
		min(e.nextCount)
	}
	return d
}

// ScheduleCountCheck asks for the cheap drift check after the debounce (the Kea lease file changed: a lease this node only received, or one that went). A burst of
// changes is one check; a renewal that changes no count costs one statistics read and no more.
func (e *Engine) ScheduleCountCheck() {
	e.mu.Lock()
	if e.cntDue.IsZero() {
		e.cntDue = e.clk.Now().Add(e.cfg.Debounce)
	}
	e.mu.Unlock()
	e.poke()
}

// Kick makes the next build push the table to dnsdist even though no name changed: dnsdist has just (re)started and holds none (Q-DNS-6). It returns at once;
// the push happens on the loop, after the usual short debounce.
func (e *Engine) Kick() {
	e.mu.Lock()
	e.pushed = false
	if e.rebuildDue.IsZero() {
		e.rebuildDue = e.clk.Now().Add(e.cfg.Debounce)
	}
	e.mu.Unlock()
	e.poke()
}

// EnablePolling turns the fallback on: the drift check every CountEvery and the full reconcile every SafetyNet (jittered), for a node whose lease-file watch cannot run.
func (e *Engine) EnablePolling() {
	e.mu.Lock()
	now := e.clk.Now()
	e.cfg.Poll = true
	e.nextSafety = now.Add(e.cfg.SafetyNet + e.cfg.Jitter(e.cfg.SafetyJitter))
	e.nextCount = now.Add(e.cfg.CountEvery)
	e.mu.Unlock()
	e.poke()
}

// SetForward sets what happens to the events this node's own Kea hook delivers (Q-DNS-6): the daemon hands them to the peer through the API. nil: nothing.
func (e *Engine) SetForward(f func([]Event)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fwd = f
}

// PeerOn is true when the zone table says an HA peer's API is configured.
func (e *Engine) PeerOn() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.zt != nil && e.zt.Peer
}

func (e *Engine) forward(evs []Event) {
	e.mu.Lock()
	f := e.fwd
	e.mu.Unlock()
	if f != nil && len(evs) > 0 {
		f(evs)
	}
}

// SetTable replaces the zone table (SIGHUP) and rebuilds.
func (e *Engine) SetTable(zt *leasezones.Table) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.zt = zt
	e.rebuildDue = e.clk.Now()
	e.poke()
}

func (e *Engine) records(now time.Time) []Record {
	recs := append([]Record(nil), e.cfg.Static...)
	return append(recs, e.ledger.Records()...)
}

// refresh recomputes the table from the ledger (no I/O besides logging).
func (e *Engine) refresh(now time.Time) {
	e.table = Resolve(e.zt, e.records(now), now)
	e.tableHash = Hash(e.table.Names)
}

// Event applies one hook event to the ledger and schedules a rebuild (R-DNSN-4: debounced, coalesced). A renewal that changes no name changes no
// ledger line worth a reload: the rebuild finds the same hash.
func (e *Engine) Event(ev Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clk.Now()
	if ev.Address == "" {
		return fmt.Errorf("event %s without an address", ev.Event)
	}
	e.cfg.Logf("hook event %s: address %s host %q mac %s", ev.Event, ev.Address, ev.Hostname, ev.MAC) // the evidence for a node whose hook does not reach the table (rig run 148)
	var changed bool
	var err error
	if ev.Removal() {
		changed, err = e.ledger.Del(ev.Address)
	} else {
		changed, err = e.ledger.Put(e.recordOf(ev, now))
	}
	if err != nil {
		return err
	}
	if changed {
		e.scheduleRebuild(now)
	}
	if !ev.Removal() {
		e.noteExpiry(e.recordOf(ev, now).Expires)
	}
	return nil
}

// scheduleRebuild arms the debounced rebuild for a change at `now` (R-DNSN-4: coalesced). The caller holds e.mu.
func (e *Engine) scheduleRebuild(now time.Time) {
	switch {
	case e.rebuildDue.IsZero():
		e.winStart = now
		e.rebuildDue = now.Add(e.cfg.Debounce)
		e.poke()
	case !e.winStart.IsZero() && e.rebuildDue.After(now):
		// trailing debounce: a later change pushes the rebuild out to Debounce after itself, capped at MaxWait after the window's first change
		due := now.Add(e.cfg.Debounce)
		if limit := e.winStart.Add(e.cfg.MaxWait); due.After(limit) {
			due = limit
		}
		if due.After(e.rebuildDue) {
			e.rebuildDue = due
			e.poke()
		}
	}
}

// scheduleSpacedRebuild arms the rebuild for a reconcile that fires by itself again and again during a burst (the count check of a node that learns leases by replication,
// one per lease-file change, a little more than Debounce apart, so the trailing window never holds two). The first rebuild after a quiet period is as prompt as any
// (Debounce), later ones are at least MaxWait after the previous build, so a burst costs about one rebuild per MaxWait (R-DNSN-4). A burst is a count-mismatch
// reconcile that is the third within 3 x Debounce: a single replicated lease, or two close together (a cleanup's removal and the next lease, rig run 793), is
// rebuilt in Debounce even when another build ran a few seconds before (Q-DNS-6; rig runs 789 and 793 measured 8 to 9 s on the standby). The caller holds e.mu.
func (e *Engine) scheduleSpacedRebuild(now time.Time) {
	recent := 0
	for _, t := range e.spaced {
		if now.Sub(t) <= 3*e.cfg.Debounce {
			recent++
		}
	}
	burst := recent >= 2
	e.spaced = append(e.spaced, now)
	if len(e.spaced) > 2 {
		e.spaced = e.spaced[len(e.spaced)-2:]
	}
	if !e.rebuildDue.IsZero() {
		e.scheduleRebuild(now)
		return
	}
	due := now.Add(e.cfg.Debounce)
	if min := e.lastBuild.Add(e.cfg.MaxWait); burst && !e.lastBuild.IsZero() && due.Before(min) {
		due = min
	}
	e.winStart = now
	e.rebuildDue = due
	e.poke()
}

// noteExpiry keeps expiryDue at the earliest expiry (a unix time) of a ledger record. The caller holds e.mu.
func (e *Engine) noteExpiry(exp int64) {
	t := time.Unix(exp, 0)
	if e.expiryDue.IsZero() || t.Before(e.expiryDue) {
		e.expiryDue = t
		e.poke()
	}
}

// armExpiry recomputes expiryDue from the ledger after a rebuild: the earliest expiry of a record that has not expired. The caller holds e.mu.
func (e *Engine) armExpiry(now time.Time) {
	e.expiryDue = time.Time{}
	for _, r := range e.ledger.Records() {
		if r.Source != SourceStatic && r.Active(now) {
			e.noteExpiry(r.Expires)
		}
	}
}

// recordOf is the ledger record of a commit or renewal: seen is the lease's cltt (a time in the future counts as now), expires is cltt + lifetime
// (or now + the default for an event without one) plus the grace window.
func (e *Engine) recordOf(ev Event, now time.Time) Record {
	seen := ev.CLTT
	if seen <= 0 || seen > now.Unix() {
		seen = now.Unix()
	}
	exp := now.Add(e.cfg.DefaultTTL).Unix()
	if ev.ValidLft > 0 {
		exp = seen + ev.ValidLft
	}
	r := Record{Name: normHost(ev.Hostname), Address: ev.Address, MAC: ev.MAC, Source: e.cfg.Node, Seen: seen, Expires: exp + int64(e.cfg.Grace/time.Second)}
	r.Since = e.sinceOf(r, now)
	return r
}

// sinceOf is when r's MAC began to hold r's name (R-DNSN-12): the earliest Since of a live ledger record with the same name and MAC (a renewal, or
// the same client on another address), else the lease's own seen time. Expiry ends the binding: an expired record is not looked at.
func (e *Engine) sinceOf(r Record, now time.Time) int64 {
	since := r.Seen
	if r.Name == "" || r.MAC == "" {
		return since
	}
	for _, o := range e.ledger.Bound(r.Name, r.MAC) {
		if o.Source != SourceStatic && o.Active(now) && o.since() < since {
			since = o.since()
		}
	}
	return since
}

// Reconcile reads every lease from the local Kea and makes the ledger agree (R-DNSN-4): at start, on a Kea/HA state change, a VRRP transition,
// `dmzctl dns reconcile` and the safety net. An unreachable or empty Kea never wipes names (the empty-Kea guard).
func (e *Engine) Reconcile(ctx context.Context, reason string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.poke() // an empty Kea sets a confirming read: the loop must arm its timer for it
	return e.reconcile(ctx, reason)
}

func (e *Engine) reconcile(ctx context.Context, reason string) error {
	return e.reconcileWith(ctx, reason, false)
}

// reconcileWith is reconcile with a choice of how the rebuild follows: at once (the start, a transition, an operator's command: someone waits for the answer), or
// through the debounced window (deferBuild: a count-mismatch reconcile on a node that learns leases by replication, which fires once per lease-file change
// of a burst and must not cost one push each; R-DNSN-4, rig run 651 K3.reloads, bug report 27).
func (e *Engine) reconcileWith(ctx context.Context, reason string, deferBuild bool) error {
	now := e.clk.Now()
	if e.cfg.Poll {
		e.nextSafety = now.Add(e.cfg.SafetyNet + e.cfg.Jitter(e.cfg.SafetyJitter))
	}
	leases, err := e.kea.Leases(ctx)
	if err != nil {
		e.st.KeaUp = false
		e.cfg.Logf("reconcile (%s): Kea unreachable, names kept: %v", reason, err)
		return err
	}
	e.st.KeaUp = true
	var live []Record
	for _, l := range leases {
		if !l.Active(float64(now.Unix())) {
			continue
		}
		live = append(live, e.recordOf(Event{Hostname: l.Hostname, Address: l.IP, MAC: l.MAC, CLTT: l.CLTT, ValidLft: l.ValidLft}, now))
	}
	dyn := 0
	for _, r := range e.ledger.Records() {
		if r.Source != SourceStatic {
			dyn++
		}
	}
	switch e.guard.decide(len(live), dyn, now, e.cfg.EmptyConfirm) {
	case guardHoldFirst, guardHoldAgain:
		e.st.EmptyHeld++
		e.confirmAt = now.Add(e.cfg.EmptyConfirm)
		e.cfg.Logf("reconcile (%s): Kea has no leases but the ledger has %d records; held until a second empty reply confirms", reason, dyn)
		return nil
	}
	e.confirmAt = time.Time{}
	have := map[string]bool{}
	added, removed := 0, 0
	for _, r := range live {
		have[r.Address] = true
		if old, ok := e.ledger.Get(r.Address); !ok {
			added++
		} else if old.Name != r.Name {
			added++
		}
		if _, err := e.ledger.Put(r); err != nil {
			return err
		}
	}
	for _, r := range e.ledger.Records() {
		if !have[r.Address] {
			if _, err := e.ledger.Del(r.Address); err != nil {
				return err
			}
			removed++
		}
	}
	e.st.Reconciles++
	e.st.LastReconcile, e.st.LastReason = now.Unix(), reason
	if added > 0 || removed > 0 {
		e.cfg.Logf("reconcile (%s): added=%d removed=%d", reason, added, removed)
	}
	if deferBuild {
		if added > 0 || removed > 0 {
			e.scheduleSpacedRebuild(now)
		}
		return nil
	}
	return e.build(ctx, now)
}

// Tick does what is due at the clock's time: the debounced rebuild, the reload retry, the confirming read of an empty Kea, the cheap count check and
// the safety net. It returns the first error of a step that failed (the step is retried by a later Tick).
func (e *Engine) Tick(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clk.Now()
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if !e.expiryDue.IsZero() && !now.Before(e.expiryDue) {
		e.expiryDue = time.Time{}
		e.scheduleRebuild(now) // R-DNSN-2 rule 2: a record has expired on this node's clock; the debounced rebuild takes it out, with no Kea event needed
	}
	if !e.rebuildDue.IsZero() && !now.Before(e.rebuildDue) {
		keep(e.build(ctx, now))
	}
	if e.needReload && !now.Before(e.retryAt) {
		keep(e.doReload(ctx, now))
	}
	if !e.confirmAt.IsZero() && !now.Before(e.confirmAt) {
		keep(e.reconcile(ctx, "empty-kea-confirm"))
	}
	if e.cfg.Poll && !now.Before(e.nextSafety) {
		keep(e.reconcile(ctx, "safety-net"))
	}
	if !e.cntDue.IsZero() && !now.Before(e.cntDue) {
		e.cntDue = time.Time{}
		keep(e.countCheck(ctx, now))
	}
	if e.cfg.Poll && !now.Before(e.nextCount) {
		e.nextCount = now.Add(e.cfg.CountEvery)
		keep(e.countCheck(ctx, now))
	}
	return first
}

// countCheck is the cheap drift check of R-DNSN-4: the ledger's active-lease count against Kea's counter, and the HA state. Only a mismatch (the same
// pair does not escalate twice) or a state change reads every lease.
func (e *Engine) countCheck(ctx context.Context, now time.Time) error {
	if st, err := e.kea.HAState(ctx); err == nil {
		if e.haState != "" && st != e.haState {
			e.haState = st
			return e.reconcile(ctx, "kea-ha-state")
		}
		e.haState = st
	}
	n, err := e.kea.Assigned(ctx)
	if err != nil {
		e.st.KeaUp = false
		return nil
	}
	e.st.KeaUp = true
	mine := 0
	for _, r := range e.ledger.Records() {
		if r.Source != SourceStatic && r.Active(now) {
			mine++
		}
	}
	if pair := [2]int{mine, n}; pair != e.lastSeen {
		e.lastSeen = pair
		e.cfg.Logf("count check: ledger active=%d, Kea assigned=%d", mine, n) // logged when the pair changes: the evidence for a standby that does not learn (rig run 144)
	}
	if n == mine {
		e.lastMis = [2]int{}
		return nil
	}
	if e.lastMis == [2]int{mine, n} {
		return nil
	}
	e.lastMis = [2]int{mine, n}
	return e.reconcileWith(ctx, fmt.Sprintf("count-mismatch ledger=%d kea=%d", mine, n), true)
}

// build makes the table, and when it differs from what the file holds writes the file and reloads dnsdist.
func (e *Engine) build(ctx context.Context, now time.Time) error {
	e.lastBuild = now
	e.rebuildDue = time.Time{}
	e.winStart = time.Time{}
	if err := e.ledger.Sync(); err != nil { // the debounce window's one fsync (Q-DNS-6)
		e.cfg.Logf("ledger fsync: %v", err)
	}
	// expired records leave the ledger on their own clock (R-DNSN-2 rule 2, 5)
	for _, r := range e.ledger.Records() {
		if r.Source != SourceStatic && !r.Active(now) {
			if _, err := e.ledger.Del(r.Address); err != nil {
				return err
			}
		}
	}
	e.refresh(now)
	e.armExpiry(now)
	logged := map[string]int64{}
	for _, l := range e.table.Losers { // a loser is logged once while it stays a loser (R-DNSN-2 rule 3)
		key := l.Rec.Address + ">" + l.Winner
		if t, ok := e.logged[key]; ok {
			logged[key] = t
			continue
		}
		logged[key] = now.Unix()
		e.cfg.Logf("conflict name=%s old=%s new=%s: %s", l.Name, l.Rec.Address, l.Winner, l.Why)
	}
	e.logged = logged
	e.st.Superseded = len(e.table.Losers)
	if e.pl != nil { // Q-DNS-6: the table goes to dnsdist as it is; nothing is written
		if e.pushed && e.tableHash == e.lastHash {
			return nil // no name changed: no push
		}
		e.lastHash = e.tableHash
		e.needReload = true
		e.retryAt = now
		e.backoff = 0
		return e.doReload(ctx, now)
	}
	if e.tableHash == e.lastHash && e.fileHash != "" {
		return nil // no name changed: no write, no reload
	}
	content := leasezones.LuaFile("Written by dmzd (dns-names) from its ledger; dnsdist merges it under the zones that register.", e.table.Names)
	if h := bytesHash([]byte(content)); h != e.fileHash {
		if err := writeAtomic(e.cfg.LuaFile, content, 0o644); err != nil {
			e.rebuildDue = now.Add(e.cfg.BackoffMin)
			return err
		}
		e.fileHash = h
		e.needReload = true
		e.retryAt = now
		e.backoff = 0
	}
	e.lastHash = e.tableHash
	if e.needReload {
		return e.doReload(ctx, now)
	}
	return nil
}

// pushTable (R-DNSN-8) sends the table to dnsdist: the changes since the last successful push as one delta when it can, the whole table at the start, after a kick, after a
// failed or doubtful delta, or when most of it changed. A failed call changes nothing here, so the retry computes the delta again against what dnsdist is known to hold.
func (e *Engine) pushTable(ctx context.Context) error {
	names := e.table.Names
	if p, ok := e.pl.(Patcher); ok && e.pushed && e.pushedNames != nil {
		var puts []leasezones.Name
		var dels []string
		have := make(map[string]bool, len(names))
		for _, n := range names {
			have[n.Name] = true
			if old, ok := e.pushedNames[n.Name]; !ok || old != n.IP {
				puts = append(puts, n)
			}
		}
		for n := range e.pushedNames {
			if !have[n] {
				dels = append(dels, n)
			}
		}
		sort.Strings(dels)
		if len(puts)+len(dels) == 0 {
			return nil
		}
		if len(puts)+len(dels) <= patchMax {
			held, err := p.Patch(ctx, puts, dels)
			if err != nil {
				return err
			}
			if held == len(names) {
				e.pushedNames = namesMap(names)
				return nil
			}
			e.cfg.Logf("dnsdist holds %d lease names after a delta, %d expected: pushing the whole table", held, len(names))
		}
	}
	if err := e.pl.Push(ctx, names); err != nil {
		return err
	}
	e.pushedNames = namesMap(names)
	return nil
}

func namesMap(names []leasezones.Name) map[string]string {
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[n.Name] = n.IP
	}
	return m
}

// doReload runs the reload; a failure keeps the old table in dnsdist and is retried with a capped exponential backoff (LEASED-SPEC 5.2).
func (e *Engine) doReload(ctx context.Context, now time.Time) error {
	var err error
	if e.pl != nil {
		err = e.pushTable(ctx)
	} else {
		err = e.rl.Reload(ctx)
	}
	if err == nil {
		e.pushed = true
		e.needReload = false
		e.backoff = 0
		e.st.Reloads++
		return nil
	}
	e.st.ReloadFailures++
	switch {
	case e.backoff == 0:
		e.backoff = e.cfg.BackoffMin
	case e.backoff*2 > e.cfg.BackoffMax:
		e.backoff = e.cfg.BackoffMax
	default:
		e.backoff *= 2
	}
	e.retryAt = now.Add(e.backoff)
	e.cfg.Logf("dnsdist reload failed (retry in %s): %v", e.backoff, err)
	return err
}

// Status is the numbers of `dmzctl dns status`.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clk.Now()
	st := e.st
	st.TableHash, st.Names, st.Records = e.tableHash, len(e.table.Names), e.ledger.Len()
	st.Active = 0
	for _, r := range e.ledger.Records() {
		if r.Source != SourceStatic && r.Active(now) {
			st.Active++
		}
	}
	st.ReloadPending = e.needReload || !e.rebuildDue.IsZero()
	return st
}

// Rows is the table with its sources, sorted by name.
func (e *Engine) Rows() []Row {
	e.mu.Lock()
	defer e.mu.Unlock()
	var rows []Row
	for _, n := range e.table.Names {
		r := Row{Name: n.Name, Address: n.IP, Zone: n.Zone, MAC: n.MAC}
		if rec, ok := e.ledger.Get(n.IP); ok {
			r.Source, r.Seen, r.Expires = rec.Source, rec.Seen, rec.Expires
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows
}

// ReloadNow forces a rewrite of the file and a reload (`dmzctl dns reload`).
func (e *Engine) ReloadNow(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fileHash, e.lastHash, e.pushed = "", "", false
	return e.build(ctx, e.clk.Now())
}

func normHost(h string) string {
	for len(h) > 0 && (h[len(h)-1] == '.' || h[len(h)-1] == ' ') {
		h = h[:len(h)-1]
	}
	return lower(h)
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func writeAtomic(path, data string, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".dmz-names-")
	if err != nil {
		return err
	}
	name := f.Name()
	_, err = f.WriteString(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, mode)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
