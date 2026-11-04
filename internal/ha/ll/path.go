// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
)

// Defaults (Q-HA-9): one heartbeat a second, the path is down after three silent intervals.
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
}

// Path is the protocol state of one interface, without sockets.
type Path struct {
	cfg Config
	mu  sync.Mutex
	seq uint64

	peerNode string
	peerBoot uint64
	peerSeq  uint64
	peerTS   int64
	peerLL   string
	lastSeen time.Time
	everSeen bool
	drops    int
	lastDrop string
	haveBoot bool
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
	p.haveBoot, p.peerNode, p.peerBoot, p.peerSeq, p.peerTS, p.peerLL = true, f.Node, f.Boot, f.Seq, f.TS, from
	if f.Kind == KindHeartbeat {
		p.lastSeen, p.everSeen = now, true
	}
	return true, f.Kind == KindHello
}

// Verdict is the path's state at the injected clock's now.
func (p *Path) Verdict() Verdict {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := Verdict{LastSeen: p.lastSeen, Seq: p.peerSeq, PeerLL: p.peerLL, Drops: p.drops}
	switch {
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
	peer := p.peerLL
	p.mu.Unlock()
	var err error
	if peer == "" {
		err = tr.Send("", p.Hello())
	} else {
		err = tr.Send(peer, p.Heartbeat())
	}
	return err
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
