// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"strconv"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// llRetry is the pause before a path whose socket could not be opened (no link-local address yet, DAD) tries again.
const llRetry = 2 * time.Second

// OpenFunc opens the link-local transport of one interface; tests inject a fake.
type OpenFunc func(iface string) (ll.Transport, error)

func openSock(iface string) (ll.Transport, error) {
	return ll.OpenSock(iface, ll.DefaultPort, 10*time.Second)
}

// llPaths is the set of link-local heartbeat paths of the guard (Q-HA-9, R-SW-24): one per HA interface and heartbeat interface, each run by
// ll.Path with the pair's sync key and reported separately. SIGHUP re-reads the interfaces and the key (Reload).
type llPaths struct {
	ctx   context.Context
	clock ha.Clock
	open  OpenFunc
	log   func(string)
	boot  uint64

	mu    sync.Mutex
	key   []byte
	paths []*llPath
}

type llPath struct {
	iface  string
	p      *ll.Path
	cancel context.CancelFunc
	mu     sync.Mutex
	err    string // why the socket is not open ("" once it is)
}

// LLInterfaces are the interfaces that carry an LL path: the HA interface, then ha.link.heartbeat_interfaces (Q-HA-9). Empty unless mode is linklocal.
func LLInterfaces(m *model.Model) []string {
	if !m.Ha.LinkLocal() {
		return nil
	}
	out := []string{m.Ha.Link.Name}
	for _, n := range m.Ha.LinkMode.HeartbeatInterfaces {
		dup := false
		for _, o := range out {
			dup = dup || o == n
		}
		if !dup {
			out = append(out, n)
		}
	}
	return out
}

// StartLL starts the paths and returns them; they stop with ctx. The pair id is the vrid, the node id the hostname (the frames carry both).
// With no LL interface (mode v4) it holds no paths until a Reload brings some.
func StartLL(ctx context.Context, m *model.Model, key []byte, clock ha.Clock, open OpenFunc, log func(string)) *llPaths {
	if open == nil {
		open = openSock
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	s := &llPaths{ctx: ctx, clock: clock, open: open, log: log, boot: binary.BigEndian.Uint64(b[:])}
	s.Reload(m, key)
	return s
}

// Reload makes the running paths match the model (R-SW-22): a path whose interface is gone stops, a new one starts, the others keep running. A
// changed key restarts them all (the key is fixed per ll.Path). It reports the interfaces added and removed.
func (s *llPaths) Reload(m *model.Model, key []byte) (added, removed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rekey := !bytes.Equal(key, s.key)
	s.key = append([]byte(nil), key...)
	want := LLInterfaces(m)
	keep := map[string]bool{}
	for _, n := range want {
		keep[n] = true
	}
	var next []*llPath
	have := map[string]bool{}
	for _, lp := range s.paths {
		if keep[lp.iface] && !rekey {
			next = append(next, lp)
			have[lp.iface] = true
			continue
		}
		lp.cancel()
		if !keep[lp.iface] {
			removed = append(removed, lp.iface)
		}
	}
	now := func() time.Time { return time.Unix(0, int64(s.clock.Now()*1e9)) }
	for _, name := range want {
		if have[name] {
			continue
		}
		ctx, cancel := context.WithCancel(s.ctx)
		lp := &llPath{iface: name, cancel: cancel, err: "socket not open yet"}
		lp.p = ll.NewPath(ll.Config{Key: s.key, Node: m.Hostname, Pair: strconv.FormatInt(m.Ha.Vrid, 10), Iface: name, Now: now, Boot: s.boot})
		next = append(next, lp)
		if !rekey {
			added = append(added, name)
		}
		go lp.run(ctx, s.open, s.log)
	}
	s.paths = next
	return added, removed
}

func (l *llPath) setErr(e string) { l.mu.Lock(); l.err = e; l.mu.Unlock() }

func (l *llPath) run(ctx context.Context, open OpenFunc, log func(string)) {
	for ctx.Err() == nil {
		tr, err := open(l.iface)
		if err != nil {
			l.setErr(err.Error())
			log("link-local path " + l.iface + ": " + err.Error())
		} else {
			l.setErr("")
			err = l.p.Run(ctx, tr)
			_ = tr.Close()
			if ctx.Err() != nil {
				return
			}
			l.setErr(err.Error())
			log("link-local path " + l.iface + ": " + err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(llRetry):
		}
	}
}

// Probe is the guard's LLProbe: the state of every path (R-SW-24).
func (s *llPaths) Probe() []ha.LLState {
	s.mu.Lock()
	paths := append([]*llPath(nil), s.paths...)
	s.mu.Unlock()
	out := make([]ha.LLState, 0, len(paths))
	for _, l := range paths {
		v := l.p.Verdict()
		st := ha.LLState{Iface: l.iface, Up: v.Up, PeerLL: v.PeerLL, Drops: v.Drops, Reason: v.Reason}
		if !v.LastSeen.IsZero() {
			st.LastSeen = float64(v.LastSeen.UnixNano()) / 1e9
		}
		l.mu.Lock()
		if l.err != "" {
			st.Up, st.Reason = false, l.err
		}
		l.mu.Unlock()
		out = append(out, st)
	}
	return out
}
