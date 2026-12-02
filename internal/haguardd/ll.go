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
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// llRetry is the pause before a path whose socket could not be opened (no link-local address yet, DAD) tries again.
const llRetry = 2 * time.Second

// OpenFunc opens the link-local transport of one interface; tests inject a fake.
type OpenFunc func(iface string) (ll.Transport, error)

func openSock(iface string) (ll.Transport, error) {
	return ll.OpenSock(iface, ll.DefaultPort, 10*time.Second)
}

// llPaths is the set of link-local heartbeat paths of the guard (Q-HA-9, R-SW-36): one per HA interface and heartbeat interface, each run by
// ll.Path with the pair's sync key and reported separately. SIGHUP re-reads the interfaces and the key (Reload).
type llPaths struct {
	ctx   context.Context
	clock ha.Clock
	open  OpenFunc
	log   func(string)
	boot  uint64
	root  string // DMZ_ROOT, from the entry point

	mu       sync.Mutex
	key      []byte
	pub, pin string // this node's pair public key and the peer's pin (Q-HA-10)
	paths    []*llPath
}

type llPath struct {
	iface  string
	p      *ll.Path
	cancel context.CancelFunc
	mu     sync.Mutex
	err    string       // why the socket is not open ("" once it is)
	tr     ll.Transport // the open socket, for the knell; nil while none is open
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
func StartLL(ctx context.Context, root string, m *model.Model, key []byte, clock ha.Clock, open OpenFunc, log func(string)) *llPaths {
	if open == nil {
		open = openSock
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	s := &llPaths{ctx: ctx, clock: clock, open: open, log: log, boot: binary.BigEndian.Uint64(b[:]), root: root}
	s.Reload(m, key)
	return s
}

// mismatch is the loud report of a pinned peer advertising another key (Q-HA-10): every refused hello logs, so the line repeats while it lasts.
func (s *llPaths) mismatch(iface string) func(pinned, seen string) {
	return func(pinned, seen string) {
		got := "no key"
		if seen != "" {
			got = pairing.Fingerprint(seen)
		}
		s.log("SECURITY: link-local path " + iface + ": the peer advertises " + got + " but " + pairing.Fingerprint(pinned) +
			" is pinned; hello refused (a re-pair is `dmzctl ha pair`, an admin decision)")
	}
}

// pairIdentity is this node's pair public key ("" until `dmzctl ha pair` made one) and the effective pin of the peer (ha.peer_key, else the stored pin).
func pairIdentity(root string, m *model.Model) (pub, pin string) {
	if _, p, err := pairing.LoadKey(paths.RP(root, paths.HAPairKey)); err == nil {
		pub = p
	}
	return pub, pairing.EffectivePin(m.Ha.PeerKey, pairing.LoadPin(paths.RP(root, paths.HAPeerPin)))
}

// Reload makes the running paths match the model (R-SW-22): a path whose interface is gone stops, a new one starts, the others keep running. A
// changed key restarts them all (the key is fixed per ll.Path). It reports the interfaces added and removed.
func (s *llPaths) Reload(m *model.Model, key []byte) (added, removed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pub, pin := pairIdentity(s.root, m)
	rekey := !bytes.Equal(key, s.key) || pub != s.pub || pin != s.pin // the key, the advertised key and the pin are fixed per ll.Path
	s.key, s.pub, s.pin = append([]byte(nil), key...), pub, pin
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
		lp.p = ll.NewPath(ll.Config{Key: s.key, Node: m.Hostname, Pair: strconv.FormatInt(m.Ha.Vrid, 10), Iface: name, Now: now, Boot: s.boot,
			Pub: pub, Pin: pin, OnMismatch: s.mismatch(name)})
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

func (l *llPath) setTr(tr ll.Transport) { l.mu.Lock(); l.tr = tr; l.mu.Unlock() }

func (l *llPath) run(ctx context.Context, open OpenFunc, log func(string)) {
	for ctx.Err() == nil {
		tr, err := open(l.iface)
		if err != nil {
			l.setErr(err.Error())
			log("link-local path " + l.iface + ": " + err.Error())
		} else {
			l.setErr("")
			l.setTr(tr)
			err = l.p.Run(ctx, tr)
			l.setTr(nil)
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

// Probe is the guard's LLProbe: the state of every path (R-SW-36).
func (s *llPaths) Probe() []ha.LLState {
	s.mu.Lock()
	paths := append([]*llPath(nil), s.paths...)
	s.mu.Unlock()
	out := make([]ha.LLState, 0, len(paths))
	for _, l := range paths {
		v := l.p.Verdict()
		st := ha.LLState{Iface: l.iface, Up: v.Up, PeerLL: v.PeerLL, Drops: v.Drops, Reason: v.Reason, Pin: string(l.p.PinState()), Drift: l.p.Drift()}
		if !v.LastSeen.IsZero() {
			st.LastSeen = float64(v.LastSeen.UnixNano()) / 1e9
		}
		if b, ok := l.p.PeerBye(); ok {
			st.Bye = &ha.LLBye{Role: b.Role, Why: b.Why, At: float64(b.At.UnixNano()) / 1e9}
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

// SendBye is the guard's knell on every link-local path (contract 9.5, R-HA-42): three frames each, 100 ms apart, the paths in parallel. It returns how many paths had an open socket.
func (s *llPaths) SendBye(role string, epoch uint64, why string) int {
	s.mu.Lock()
	paths := append([]*llPath(nil), s.paths...)
	s.mu.Unlock()
	var wg sync.WaitGroup
	var n int
	var nm sync.Mutex
	for _, l := range paths {
		l.mu.Lock()
		tr := l.tr
		l.mu.Unlock()
		if tr == nil {
			continue
		}
		wg.Add(1)
		go func(l *llPath, tr ll.Transport) {
			defer wg.Done()
			if l.p.SendBye(tr, role, epoch, why) == nil {
				nm.Lock()
				n++
				nm.Unlock()
			}
		}(l, tr)
	}
	wg.Wait()
	return n
}
