// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// maxNodes bounds the replay table: one pair has two nodes, a holder of the key could otherwise grow it without end.
const maxNodes = 8

// Server answers the lease requests of one pair (Q-LEASE-5: one witness serves one pair). Handle is the whole protocol on bytes; Serve is the socket.
type Server struct {
	Pair, Name string
	Key        []byte
	StatePath  string // "" keeps no state file (tests)

	// Now is the wall clock (epoch seconds for the frame timestamp window); Mono is the monotonic offset the grant table runs on (R-SW-25).
	Now  func() time.Time
	Mono func() time.Duration
	Logf func(format string, args ...any)

	mu      sync.Mutex
	w       *lease.Witness
	boot    uint64
	seq     uint64
	peers   map[string]peerState
	stats   Stats
	started time.Time
}

type peerState struct {
	boot, seq uint64
	ts        int64
}

// Stats counts what the server saw; it is what `dmzd-witness status` and a metrics page show.
type Stats struct {
	Served     uint64
	Granted    uint64
	Refused    uint64
	Dropped    uint64 // bad MAC, wrong pair, replay, malformed
	SaveErrors uint64
}

// NewServer loads the state file (a corrupt one is an error: the epoch must never go back) and starts the grant table at monotonic offset 0.
func NewServer(pair, name string, key []byte, statePath string, l, g time.Duration) (*Server, error) {
	if pair == "" {
		return nil, errors.New("a witness serves one pair: --pair is required (Q-LEASE-5)")
	}
	if len(key) < ha.MinKey {
		return nil, fmt.Errorf("the key is shorter than %d bytes", ha.MinKey)
	}
	var st lease.State
	if statePath != "" {
		var err error
		if st, err = lease.LoadState(statePath); err != nil {
			return nil, err
		}
		if st.Pair != "" && st.Pair != pair {
			return nil, fmt.Errorf("%s belongs to pair %q, not %q", statePath, st.Pair, pair)
		}
	}
	now := time.Now()
	s := &Server{Pair: pair, Name: name, Key: key, StatePath: statePath, Now: time.Now, Logf: log.Printf, peers: map[string]peerState{}, started: now}
	s.Mono = func() time.Duration { return time.Since(now) }
	s.w = lease.NewWitness(l, g, st, 0)
	s.boot = uint64(now.UnixNano())
	return s, nil
}

// Stats returns a copy of the counters.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// State is the current holder and epoch.
func (s *Server) State() lease.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.State(s.Pair)
}

func (s *Server) drop(why string) ([]byte, bool) {
	s.stats.Dropped++
	if s.Logf != nil {
		s.Logf("dropped a datagram: %s", why)
	}
	return nil, false
}

// Handle answers one datagram. It returns the answer to send and true, or false when the datagram is dropped (a forged, replayed, foreign-pair or
// malformed datagram gets no answer at all, so the witness reflects and amplifies nothing).
func (s *Server) Handle(b []byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := Decode(s.Key, b)
	if err != nil {
		return s.drop(err.Error())
	}
	if f.Kind != KindReq || f.Pair != s.Pair {
		return s.drop("not a request for pair " + s.Pair)
	}
	if f.Node == "" || len(f.Node) > MaxNode {
		return s.drop("bad node name")
	}
	now := s.Now()
	if d := now.Unix() - f.TS; d > ha.ReplayWindow || d < -ha.ReplayWindow {
		return s.drop("timestamp outside the replay window")
	}
	// replay: seq strictly increasing within a boot; a new boot only with a newer timestamp (the rule of internal/ha/ll)
	if p, ok := s.peers[f.Node]; ok {
		switch {
		case f.Boot == p.boot && f.Seq <= p.seq:
			return s.drop("replayed or reordered request from " + f.Node)
		case f.Boot != p.boot && f.TS <= p.ts:
			return s.drop("request of a new boot with an old timestamp from " + f.Node)
		}
	} else if len(s.peers) >= maxNodes {
		return s.drop("too many node names")
	}
	s.peers[f.Node] = peerState{boot: f.Boot, seq: f.Seq, ts: f.TS}

	ans := s.w.Handle(s.Mono(), f.Op, f.Node, f.Epoch)
	if ans.Changed && s.StatePath != "" {
		if err := lease.SaveState(s.StatePath, s.w.State(s.Pair)); err != nil {
			s.stats.SaveErrors++
			if s.Logf != nil {
				s.Logf("cannot save %s: %v", s.StatePath, err)
			}
		}
	}
	s.stats.Served++
	switch ans.Kind {
	case lease.KindGrant:
		s.stats.Granted++
		if ans.Changed && s.Logf != nil {
			s.Logf("lease granted to %s, epoch %d", ans.Holder, ans.Epoch)
		}
	case lease.KindRefuse:
		s.stats.Refused++
	}
	s.seq++
	out := Frame{Kind: ans.Kind, Node: f.Node, Wit: s.Name, Pair: s.Pair, Boot: s.boot, Seq: s.seq, RBoot: f.Boot, RSeq: f.Seq, TS: now.Unix(),
		Epoch: ans.Epoch, Holder: ans.Holder, LMS: s.w.L.Milliseconds(), LeftMS: ans.Left.Milliseconds(), Reason: ans.Reason}
	return Encode(s.Key, out), true
}

// Serve reads datagrams from pc until ctx ends, answering each in turn (one pair, two nodes, a few datagrams a second: no concurrency needed).
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, MaxFrame+1)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if out, ok := s.Handle(buf[:n]); ok {
			if _, err := pc.WriteTo(out, addr); err != nil && s.Logf != nil {
				s.Logf("answer to %s: %v", addr, err)
			}
		}
	}
}
