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

// Answer is the witness's reply to one request.
type Answer struct {
	Kind    string
	Holder  string        // the holder after the request ("" when none)
	Epoch   uint64        // the current epoch
	Left    time.Duration // the promise remaining, 0 when none
	Reason  string
	Changed bool // holder or epoch changed: the caller persists State
}

// Witness is the witness's grant table: one holder at a time, a monotonically increasing epoch, and a promise that ends at t_grant + L + G (R-SW-25,
// R-SW-29). It is pure: the caller passes its own monotonic offset as now.
type Witness struct {
	L, G    time.Duration
	holder  string
	epoch   uint64
	promise Grantor
}

// NewWitness restores a witness from a saved state. started is the monotonic offset of the start. With a recorded holder the witness acts as if it had just
// granted that holder: its promise runs L+G from the start, because the lease the holder still holds cannot be known (R-SW-29).
func NewWitness(l, g time.Duration, st State, started time.Duration) *Witness {
	w := &Witness{L: l, G: g, holder: st.Holder, epoch: st.Epoch}
	w.promise = Grantor{L: l, G: g}
	if st.Holder != "" {
		w.promise.Grant(started)
	}
	return w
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
	running := w.promise.PromiseRunning(now)
	ans := func(kind, reason string, changed bool) Answer {
		return Answer{Kind: kind, Holder: w.holder, Epoch: w.epoch, Left: w.left(now), Reason: reason, Changed: changed}
	}
	switch op {
	case OpAcquire:
		if w.holder != "" && w.holder != node && running {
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
	case OpProbe:
		return ans(KindInfo, "", false)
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
	if _, err := f.Write(append(b, '\n')); err != nil {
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
