// SPDX-License-Identifier: GPL-2.0-only

package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Ops a node may ask of the witness (R-SW-29).
const (
	OpAcquire = "acquire"
	OpRenew   = "renew"
	OpRelease = "release"
	OpProbe   = "probe"
	OpSeize   = "seize" // force-up with --seize (contract 9.6): the lease at once, a higher epoch, whatever the promise
)

// Answer kinds.
const (
	KindGrant  = "grant"
	KindRefuse = "refuse"
	KindInfo   = "info"
)

// State is what the witness keeps across a restart (R-SW-29): the epoch must never go back, and the last holder is remembered so a restart cannot
// hand the lease to another node while the old holder's lease may still run.
type State struct {
	Pair   string `json:"pair"`
	Holder string `json:"holder"`
	Epoch  uint64 `json:"epoch"`
}

// Modes of the witness (contract ha-lease 9.1): startup grants nothing new, established is the rule of section 8, faulted is up but unable to operate,
// stopping is the short time between the signal and the exit.
const (
	ModeStartup     = "startup"
	ModeEstablished = "established"
	ModeFaulted     = "faulted"
	ModeStopping    = "stopping"
)

// Causes a witness gives for being faulted or stopping (contract 9.13).
const (
	CauseStateWrite      = "state-write"
	CauseStateCorrupt    = "state-corrupt"
	CauseClock           = "clock"
	CauseStartupStuck    = "startup-stuck"
	CauseShutdown        = "shutdown"
	CauseShutdownPlanned = "shutdown-planned"
)

// Startup is the startup rule (contract 9.1): S has to have passed and X confirmed signed requests have to have come from each node heard from, with an accepted
// clock. The zero value means no startup phase: the witness is established from the start (the unit tests, and a witness started with --startup 0).
type Startup struct {
	S time.Duration
	X int
}

// ClockWindow is how long a rejected timestamp keeps the clock "not accepted" (the replay window of the sync channel, 10 s).
const ClockWindow = 10 * time.Second

// Answer is the witness's reply to one request.
type Answer struct {
	Kind      string
	Holder    string        // the holder after the request ("" when none)
	Epoch     uint64        // the current epoch
	Left      time.Duration // the promise remaining, 0 when none
	Reason    string
	Changed   bool          // holder or epoch changed: the caller persists State
	Mode      string        // the witness's mode when it answered
	Cause     string        // why it is faulted or stopping
	StateLost bool          // the witness adopted an epoch above its own (it lost its state)
	StartLeft time.Duration // startup: time left of S
}

// Witness is the witness's grant table: one holder at a time, a monotonically increasing epoch, and a promise that ends at t_grant + L + G (R-SW-25,
// R-SW-29), and the mode machine of 9.1. It is pure: the caller passes its own monotonic offset as now.
type Witness struct {
	L, G    time.Duration
	holder  string
	epoch   uint64
	promise Grantor

	start       Startup
	started     time.Duration
	conf        map[string]int
	established bool
	clockBad    bool
	clockBadAt  time.Duration
	fault       string
	stopping    bool
	stateLost   bool
}

// NewWitness restores a witness from a saved state. started is the monotonic offset of the start. With a recorded holder the witness acts as if it had just
// granted that holder: its promise runs L+G from the start, because the lease the holder still holds cannot be known (R-SW-29). It has no startup phase;
// SetStartup adds one.
func NewWitness(l, g time.Duration, st State, started time.Duration) *Witness {
	w := &Witness{L: l, G: g, holder: st.Holder, epoch: st.Epoch, started: started, conf: map[string]int{}, established: true}
	w.promise = Grantor{L: l, G: g}
	if st.Holder != "" {
		w.promise.Grant(started)
	}
	return w
}

// SetStartup sets the startup rule; call it before the first request.
func (w *Witness) SetStartup(s Startup) { w.start = s; w.established = s.S == 0 && s.X == 0 }

// Confirm counts one valid, fresh, signed request from node (a confirmation of startup).
func (w *Witness) Confirm(node string) { w.conf[node]++ }

// ClockRejected records that an authenticated frame was dropped for its timestamp at now: the clock is not accepted for ClockWindow.
func (w *Witness) ClockRejected(now time.Duration) { w.clockBad, w.clockBadAt = true, now }

// Fault latches a fault with its cause (a failed state write, a corrupt state); ClearFault ends it.
func (w *Witness) Fault(cause string) { w.fault = cause }
func (w *Witness) ClearFault()        { w.fault = "" }

// Faulted returns the latched fault cause, "" when none.
func (w *Witness) Faulted() string { return w.fault }

// Stop puts the witness in mode stopping (contract 9.13): no new grants, the holder's renewals still honoured.
func (w *Witness) Stop() { w.stopping = true }

// Confirmations returns a copy of the per-node confirmation counts.
func (w *Witness) Confirmations() map[string]int {
	out := make(map[string]int, len(w.conf))
	for k, v := range w.conf {
		out[k] = v
	}
	return out
}

// StateLost reports whether the witness adopted an epoch above its own.
func (w *Witness) StateLost() bool { return w.stateLost }

func (w *Witness) clockOK(now time.Duration) bool {
	return !w.clockBad || now-w.clockBadAt >= ClockWindow
}

// Mode is the witness's mode at now, with its cause (faulted, stopping) and the startup time left. Established is latched once reached. A witness that has
// heard nodes but cannot finish startup within 2 x S (a clock that is not accepted, a node that never confirms) is faulted with cause startup-stuck, and is
// established as soon as the conditions hold; a witness nobody talks to stays in startup.
func (w *Witness) Mode(now time.Duration) (mode, cause string, left time.Duration) {
	switch {
	case w.stopping:
		return ModeStopping, "", 0
	case w.fault != "":
		return ModeFaulted, w.fault, 0
	case w.established:
		return ModeEstablished, "", 0
	}
	elapsed := now - w.started
	ok := elapsed >= w.start.S && len(w.conf) > 0 && w.clockOK(now)
	for _, c := range w.conf {
		if c < w.start.X {
			ok = false
		}
	}
	if ok {
		w.established = true
		return ModeEstablished, "", 0
	}
	if len(w.conf) > 0 && elapsed >= 2*w.start.S {
		return ModeFaulted, CauseStartupStuck, 0
	}
	if l := w.start.S - elapsed; l > 0 {
		return ModeStartup, "", l
	}
	return ModeStartup, "", 0
}

// State is the part to persist.
func (w *Witness) State(pair string) State {
	return State{Pair: pair, Holder: w.holder, Epoch: w.epoch}
}

func (w *Witness) left(now time.Duration) time.Duration {
	if end, ok := w.promise.PromiseEnds(); ok && w.promise.PromiseRunning(now) {
		return end - now
	}
	return 0
}

// Handle applies one request from node at witness time now. epoch is the epoch the node believes it holds (renew and release; 0 otherwise).
func (w *Witness) Handle(now time.Duration, op, node string, epoch uint64) Answer {
	mode, cause, startLeft := w.Mode(now)
	running := w.promise.PromiseRunning(now)
	ans := func(kind, reason string, changed bool) Answer {
		return Answer{Kind: kind, Holder: w.holder, Epoch: w.epoch, Left: w.left(now), Reason: reason, Changed: changed,
			Mode: mode, Cause: cause, StateLost: w.stateLost, StartLeft: startLeft}
	}
	if op == OpProbe {
		return ans(KindInfo, "", false)
	}
	if mode == ModeFaulted {
		return ans(KindRefuse, "faulted: "+cause, false)
	}
	switch op {
	case OpAcquire, OpSeize:
		switch mode {
		case ModeStartup:
			return ans(KindRefuse, fmt.Sprintf("starting, %d s left", int((startLeft+time.Second-1)/time.Second)), false)
		case ModeStopping:
			return ans(KindRefuse, "stopping", false)
		}
		if op == OpAcquire && w.holder != "" && w.holder != node && running {
			return ans(KindRefuse, "held by "+w.holder, false)
		}
		changed := false
		if w.holder != node {
			w.holder = node
			w.epoch++
			changed = true
		}
		w.promise.Grant(now)
		return ans(KindGrant, "", changed)
	case OpRenew:
		switch {
		case mode == ModeStartup && epoch > w.epoch:
			// adoption (contract 9.15): after lost state the witness takes the highest epoch an authenticated node presents, never answering lower than a node has seen
			w.holder, w.epoch, w.stateLost = node, epoch, true
			w.promise.Grant(now)
			return ans(KindGrant, "", true)
		case w.holder != node:
			if w.holder == "" {
				return ans(KindRefuse, "not the holder: acquire first", false)
			}
			return ans(KindRefuse, "held by "+w.holder, false)
		case epoch != w.epoch:
			return ans(KindRefuse, fmt.Sprintf("stale epoch %d, current %d", epoch, w.epoch), false)
		}
		w.promise.Grant(now)
		return ans(KindGrant, "", false)
	case OpRelease:
		if w.holder != node || epoch != w.epoch {
			return ans(KindRefuse, "not the holder at this epoch", false)
		}
		w.promise.Clear()
		return ans(KindGrant, "released", false)
	}
	return ans(KindRefuse, "unknown op", false)
}

// LoadState reads a state file; a missing file is the empty state (epoch 0, no holder).
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, fmt.Errorf("%s: %w", path, err)
	}
	return st, nil
}

// SaveState writes the state atomically with mode 0600 (R-SEC-41's habit for anything the witness owns).
func SaveState(path string, st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(b, '\n'))
}

// WriteFileAtomic writes data to path through a temp file in the same directory: mode 0600, fsync, rename (the directory is made 0700). A few writes in the life
// of an SD card: callers write only when something changed.
func WriteFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
