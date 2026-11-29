// SPDX-License-Identifier: GPL-2.0-only

// Package llsim is a scripted peer on the HA link for tests of `dmzctl ha pair` and of the pairing exchange in package ll (R-SW-38, Q-HA-20). It is a
// ll.Transport: whatever the node under test sends is handled by the peer's own ll.Path and answered with the peer's hello, its commitment and, only once
// it holds the node's commitment, its reveal. Fields change what the peer does, so a test can play an old node, a node that changes its key after the
// reveal, or one that reveals before it commits.
package llsim

import (
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
)

// Peer is the other node.
type Peer struct {
	Path *ll.Path // the honest path: hello, commitment, reveal and the handling of what the node sends
	// Reveal, when set, makes the reveal frames come from this path instead of Path: an attacker that committed to one share and reveals another. It needs
	// another Boot than Path so the sequence numbers do not collide.
	Reveal *ll.Path
	// Old plays a node of pairing protocol 1: a hello with a key and nothing else.
	Old bool
	// RevealFirst sends the reveal without waiting for the node's commitment.
	RevealFirst bool
	// Silent plays a node that commits but never reveals.
	Silent bool
	// DropReveals loses the first n reveal frames the node under test sends (a lossy link, report-73).
	DropReveals int

	mu  sync.Mutex
	key []byte // the sync key, to read the kind of a dropped frame
	q   [][]byte
}

// New makes a peer with the given path configuration; Key, Pair, Iface, Now and Boot get defaults when empty.
func New(c ll.Config) *Peer {
	if c.Key == nil {
		c.Key = []byte("0123456789abcdef0123456789abcdef")
	}
	if c.Pair == "" {
		c.Pair = "10"
	}
	if c.Iface == "" {
		c.Iface = "ha0"
	}
	if c.Node == "" {
		c.Node = "fw-b"
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Boot == 0 {
		c.Boot = 5
	}
	return &Peer{Path: ll.NewPath(c), key: c.Key}
}

// Send implements ll.Transport.
func (p *Peer) Send(to string, b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.DropReveals > 0 {
		if f, err := ll.Decode(p.key, b); err == nil && f.Kind == ll.KindPairReveal {
			p.DropReveals--
			return nil
		}
	}
	p.Path.Handle(b, "fe80::1")
	p.q = append(p.q, p.Path.Hello())
	if p.Old {
		return nil
	}
	p.q = append(p.q, p.Path.PairCommit())
	rev := p.Path
	if p.Reveal != nil {
		rev = p.Reveal
	}
	if (p.Path.PeerCommitted() || p.RevealFirst) && !p.Silent {
		p.q = append(p.q, rev.PairReveal())
	}
	return nil
}

// Recv implements ll.Transport.
func (p *Peer) Recv(d time.Duration) ([]byte, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.q) == 0 {
		p.mu.Unlock()
		time.Sleep(time.Millisecond)
		p.mu.Lock()
		return nil, "", ll.ErrTimeout
	}
	b := p.q[0]
	p.q = p.q[1:]
	return b, "fe80::2", nil
}

// Close implements ll.Transport.
func (p *Peer) Close() error { return nil }
