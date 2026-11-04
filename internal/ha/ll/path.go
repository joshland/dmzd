// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// Defaults (Q-HA-9): one heartbeat a second, the path is down after three silent intervals.
// helloEvery: a hello (with the pair key) goes to a known peer every this many ticks, so a restarted peer relearns the key.
const helloEvery = 5

const (
	DefaultInterval = time.Second
	DefaultPort     = 7946
	GroupAllNodes   = "ff02::1"
)

// Verdict is the state of one path (R-SW-24).
type Verdict struct {
	Up       bool
	LastSeen time.Time
	Seq      uint64
	PeerLL   string
	Drops    int
	Reason   string
}

// Transport carries datagrams on one interface. Send with to == "" goes to the all-nodes group. Recv waits up to d and returns the datagram and the
// sender's link-local address; it returns ErrTimeout when nothing came.
type Transport interface {
	Send(to string, b []byte) error
	Recv(d time.Duration) (b []byte, from string, err error)
	Close() error
}

// ErrTimeout is Transport.Recv's "nothing arrived".
var ErrTimeout = fmt.Errorf("ll: receive timeout")

// Config is one path.
type Config struct {
	Key      []byte // the pair's HA (sync) key
	Node     string
	Pair     string // vrid
	Iface    string
	Interval time.Duration // 0 = DefaultInterval
	Timeout  time.Duration // 0 = 3 * Interval
	Now      func() time.Time
	Boot     uint64 // this process start; random in production

	// Pub is this node's pair public key, advertised in the hello (Q-HA-10); "" advertises none. Pin is the peer's pinned key ("" = unpinned): with a pin,
	// a hello with another key (or none) is dropped and OnMismatch is called, so the change is logged loudly. Heartbeats work unpinned (R-SW-24).
	Pub        string
	Pin        string
	OnMismatch func(pinned, seen string)
}

// Path is the protocol state of one interface, without sockets.
type Path struct {
	cfg   Config
	mu    sync.Mutex
	seq   uint64
	steps int

	peerNode    string
	peerBoot    uint64
	peerSeq     uint64
	peerTS      int64
	peerLL      string
	lastSeen    time.Time
	everSeen    bool
	drops       int
	lastDrop    string
	haveBoot    bool
	peerPub     string
	keyMismatch bool // the last hello carried a key other than the pin
}

// NewPath builds a path and fills the defaults.
func NewPath(c Config) *Path {
	if c.Interval <= 0 {
		c.Interval = DefaultInterval
	}
	if c.Timeout <= 0 {
		c.Timeout = 3 * c.Interval
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Path{cfg: c}
}

func (p *Path) frame(kind string) []byte {
	p.mu.Lock()
	p.seq++
	f := Frame{Kind: kind, Node: p.cfg.Node, Pair: p.cfg.Pair, Iface: p.cfg.Iface, Boot: p.cfg.Boot, Seq: p.seq, TS: p.cfg.Now().Unix()}
	if kind == KindHello {
		f.Pub = p.cfg.Pub
	}
	p.mu.Unlock()
	return Encode(p.cfg.Key, f)
}

// Hello returns a signed hello; Heartbeat a signed heartbeat.
func (p *Path) Hello() []byte     { return p.frame(KindHello) }
func (p *Path) Heartbeat() []byte { return p.frame(KindHeartbeat) }

func (p *Path) drop(reason string) {
	p.drops++
	p.lastDrop = reason
}

// Handle processes a datagram from a link-local source. It reports whether the frame was valid and whether a reply heartbeat is due (a hello).
// Invalid frames are counted and never touch the peer address.
func (p *Path) Handle(b []byte, from string) (ok, reply bool) {
	f, err := Decode(p.cfg.Key, b)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.drop(err.Error())
		return false, false
	}
	if f.Pair != p.cfg.Pair || f.Iface != p.cfg.Iface {
		// The interface name is local to each node in principle, but the pair uses the same names (zones by interface name); a mismatch is a miswired path.
		p.drop("pair or interface mismatch")
		return false, false
	}
	if f.Node == p.cfg.Node {
		return false, false // our own multicast hello looped back: not a drop
	}
	if f.Kind == KindHello && p.cfg.Pin != "" && f.Pub != p.cfg.Pin {
		// Q-HA-10: a pinned peer's key never changes by itself; another key (or none) is rejected, and the callback logs it loudly. Not remembered as the peer.
		p.drop("peer key does not match the pin")
		p.keyMismatch = true // Q-HA-10: the path of a peer with another key is not a live peer, even if its signed heartbeats still verify
		if p.cfg.OnMismatch != nil {
			cb := p.cfg.OnMismatch
			defer cb(p.cfg.Pin, f.Pub)
		}
		return false, false
	}
	now := p.cfg.Now()
	if math.Abs(float64(now.Unix()-f.TS)) > ha.ReplayWindow {
		p.drop("stale timestamp")
		return false, false
	}
	if p.haveBoot && f.Node == p.peerNode {
		switch {
		case f.Boot == p.peerBoot:
			if f.Seq <= p.peerSeq {
				p.drop("replayed sequence")
				return false, false
			}
		case f.TS < p.peerTS:
			p.drop("replayed boot")
			return false, false
		}
	}
	if f.Kind == KindHello {
		p.peerPub = f.Pub
		p.keyMismatch = false
	}
	p.haveBoot, p.peerNode, p.peerBoot, p.peerSeq, p.peerTS, p.peerLL = true, f.Node, f.Boot, f.Seq, f.TS, from
	if f.Kind == KindHeartbeat {
		p.lastSeen, p.everSeen = now, true
	}
	return true, f.Kind == KindHello
}

// PeerKey is the public key the peer advertised in its last accepted hello ("" = none seen).
func (p *Path) PeerKey() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.peerPub
}

// PinState is the peer's key against the pin (Q-HA-10).
func (p *Path) PinState() pairing.PinState {
	p.mu.Lock()
	mm := p.keyMismatch
	p.mu.Unlock()
	if mm {
		return pairing.Mismatch // the refused hello is not remembered, but the path must say so
	}
	return pairing.Check(p.cfg.Pin, p.PeerKey())
}

// KeyBearingAllowed is the gate for key-bearing state (the overlay): true only for a pinned peer that advertised exactly the pinned key.
func (p *Path) KeyBearingAllowed() bool { return p.PinState() == pairing.Pinned }

// Verdict is the path's state at the injected clock's now.
func (p *Path) Verdict() Verdict {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := Verdict{LastSeen: p.lastSeen, Seq: p.peerSeq, PeerLL: p.peerLL, Drops: p.drops}
	switch {
	case p.keyMismatch:
		v.Reason = "peer key does not match the pin"
	case !p.everSeen:
		v.Reason = "no heartbeat yet"
		if p.lastDrop != "" {
			v.Reason += " (last drop: " + p.lastDrop + ")"
		}
	case p.cfg.Now().Sub(p.lastSeen) > p.cfg.Timeout:
		v.Reason = "no heartbeat for " + p.cfg.Now().Sub(p.lastSeen).Round(time.Millisecond).String()
	default:
		v.Up = true
	}
	return v
}

// Step is one tick of the loop: send a hello while the peer is unknown, otherwise a heartbeat to it; then drain what arrives for up to Interval.
func (p *Path) Step(tr Transport) error {
	p.mu.Lock()
	peer, pub := p.peerLL, p.peerPub
	p.steps++
	again := p.steps%helloEvery == 0
	p.mu.Unlock()
	if peer == "" {
		return tr.Send("", p.Hello())
	}
	// A heartbeat carries no key. A peer that restarted answers our heartbeats but only learns our key from a hello, and we only learn its key from its
	// hello (it sends them while it does not know us): while the peer's key is not the pin, and every helloEvery ticks, a unicast hello goes out too.
	if p.cfg.Pin != "" && pub != p.cfg.Pin || again {
		if err := tr.Send(peer, p.Hello()); err != nil {
			return err
		}
	}
	return tr.Send(peer, p.Heartbeat())
}

// Pump handles one received datagram (or a timeout) and answers a hello at once. It returns nil on a timeout.
func (p *Path) Pump(tr Transport, wait time.Duration) error {
	b, from, err := tr.Recv(wait)
	if err == ErrTimeout {
		return nil
	}
	if err != nil {
		return err
	}
	if ok, reply := p.Handle(b, from); ok && reply {
		return tr.Send(from, p.Heartbeat())
	}
	return nil
}

// Run drives the path until ctx ends: a Step every Interval, receiving in between. Send errors (the peer's address gone, link down) are not
// fatal: the verdict goes down by itself.
func (p *Path) Run(ctx context.Context, tr Transport) error {
	tick := time.NewTicker(p.cfg.Interval)
	defer tick.Stop()
	errc := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			if err := p.Pump(tr, p.cfg.Interval/2); err != nil {
				errc <- err
				return
			}
		}
	}()
	_ = p.Step(tr)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return err
		case <-tick.C:
			_ = p.Step(tr)
		}
	}
}
