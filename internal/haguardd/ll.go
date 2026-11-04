// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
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
// ll.Path with the pair's sync key and reported separately.
type llPaths struct {
	paths []*llPath
}

type llPath struct {
	iface string
	p     *ll.Path
	mu    sync.Mutex
	err   string // why the socket is not open ("" once it is)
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
func StartLL(ctx context.Context, m *model.Model, key []byte, clock ha.Clock, open OpenFunc, log func(string)) *llPaths {
	if open == nil {
		open = openSock
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	boot := binary.BigEndian.Uint64(b[:])
	now := func() time.Time { return time.Unix(0, int64(clock.Now()*1e9)) }
	s := &llPaths{}
	for _, name := range LLInterfaces(m) {
		lp := &llPath{iface: name, err: "socket not open yet"}
		lp.p = ll.NewPath(ll.Config{Key: key, Node: m.Hostname, Pair: strconv.FormatInt(m.Ha.Vrid, 10), Iface: name, Now: now, Boot: boot})
		s.paths = append(s.paths, lp)
		go lp.run(ctx, open, log)
	}
	return s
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
	out := make([]ha.LLState, 0, len(s.paths))
	for _, l := range s.paths {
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
