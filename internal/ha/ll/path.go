// SPDX-License-Identifier: GPL-2.0-only

package ll

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/drift"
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

// Verdict is the state of one path (R-SW-36).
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
	// a hello with another key (or none) is dropped and OnMismatch is called, so the change is logged loudly. Heartbeats work unpinned (R-SW-36).
	Pub        string
	Nonce      []byte // this node's pairing nonce (pairing.NonceLen bytes) for the commit-then-reveal exchange of `dmzctl ha pair` (Q-HA-20); nil outside pairing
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

	// the peer's death knell (R-HA-42): set by an accepted bye, cleared by a frame of a new boot; a heartbeat of the same boot after it is ignored
	bye *ByeInfo

	// the peer's clock against ours (R-HA-34): the smoothed offset of every frame that passed the MAC and the replay rules, including one refused only
	// as stale, so a peer beyond the replay window is still measured. driftBoot, driftSeq and driftTS are the replay memory of that reading.
	drift     drift.State
	driftBoot uint64
	driftSeq  uint64
	driftTS   int64
	driftSeen bool

	// the pairing exchange (Q-HA-20): the peer's commitment (the first one wins), its verified reveal, and the first thing that went wrong
	peerCommit string
	peerShare  *pairing.Share
	pairErr    error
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
	switch kind {
	case KindHello:
		f.Pub = p.cfg.Pub
	case KindPairCommit:
		f.PV, f.Com = pairing.PairVersion, pairing.Commit(pairing.Share{Pub: p.cfg.Pub, Nonce: p.cfg.Nonce})
	case KindPairReveal:
		f.PV, f.Pub, f.Nonce = pairing.PairVersion, p.cfg.Pub, hex.EncodeToString(p.cfg.Nonce)
	}
	p.mu.Unlock()
	return Encode(p.cfg.Key, f)
}

// ByeInfo is what the peer's death knell said.
type ByeInfo struct {
	Role  string
	Epoch uint64
	Why   string
	At    time.Time
}

// ByeRepeat and ByeGap: the knell goes out three times, 100 ms apart, because one lost datagram must not decide (contract 9.5).
const (
	ByeRepeat = 3
	ByeGap    = 100 * time.Millisecond
)

// PeerBye is the peer's knell on this path, while it holds (a frame of a new boot from the peer clears it).
func (p *Path) PeerBye() (ByeInfo, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bye == nil {
		return ByeInfo{}, false
	}
	return *p.bye, true
}

// SendBye sends this node's knell ByeRepeat times, ByeGap apart, to the peer's address (the all-nodes group when none is known yet).
func (p *Path) SendBye(tr Transport, role string, epoch uint64, why string) error {
	p.mu.Lock()
	peer := p.peerLL
	p.mu.Unlock()
	var first error
	for i := 0; i < ByeRepeat; i++ {
		p.mu.Lock()
		p.seq++
		f := Frame{Kind: KindBye, Node: p.cfg.Node, Pair: p.cfg.Pair, Iface: p.cfg.Iface, Boot: p.cfg.Boot, Seq: p.seq, TS: p.cfg.Now().Unix(), Role: role, Epoch: epoch, Why: why}
		p.mu.Unlock()
		if err := tr.Send(peer, Encode(p.cfg.Key, f)); err != nil && first == nil {
			first = err
		}
		if i < ByeRepeat-1 {
			time.Sleep(ByeGap)
		}
	}
	return first
}

// Hello returns a signed hello; Heartbeat a signed heartbeat.
func (p *Path) Hello() []byte     { return p.frame(KindHello) }
func (p *Path) Heartbeat() []byte { return p.frame(KindHeartbeat) }

// PairCommit returns this node's signed commitment (pairing.Commit of cfg.Pub and cfg.Nonce).
func (p *Path) PairCommit() []byte { return p.frame(KindPairCommit) }

// PairReveal returns this node's signed reveal of its key and nonce. The caller sends it only once the peer's commitment is held (PeerCommitted): the
// order is what makes the code unchoosable (Q-HA-20).
func (p *Path) PairReveal() []byte { return p.frame(KindPairReveal) }

// PeerCommitted reports whether the peer's commitment has been received.
func (p *Path) PeerCommitted() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.peerCommit != ""
}

// PeerShare is the peer's revealed share, once it was received and opened the peer's commitment.
func (p *Path) PeerShare() (pairing.Share, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peerShare == nil {
		return pairing.Share{}, false
	}
	return *p.peerShare, true
}

// PairErr is the first violation of the exchange: a changed commitment, or a reveal that does not open the commitment (or came before it).
func (p *Path) PairErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pairErr
}

// handlePair processes a pc or pr frame that passed every other check; p.mu is held. It reports whether the frame was accepted.
func (p *Path) handlePair(f Frame) bool {
	switch f.Kind {
	case KindPairCommit:
		if !pairing.ValidCommit(f.Com) {
			p.drop("malformed commitment")
			return false
		}
		switch {
		case p.peerCommit == "":
			p.peerCommit = f.Com
		case p.peerCommit != f.Com:
			p.pairErr = errors.New("the peer sent a second, different commitment: pairing restarted on it, or a third party is answering; run `dmzctl ha pair` on both nodes again")
			p.drop("changed commitment")
			return false
		}
	case KindPairReveal:
		nonce, err := hex.DecodeString(f.Nonce)
		sh := pairing.Share{Pub: f.Pub, Nonce: nonce}
		switch {
		case p.peerCommit == "":
			p.pairErr = errors.New("the peer revealed its key before it committed to it: refused (Q-HA-20)")
			p.drop("reveal before commitment")
			return false
		case err != nil || !pairing.VerifyReveal(p.peerCommit, sh):
			p.pairErr = errors.New("the peer's revealed key and nonce do not match its commitment: refused. Someone on the link is choosing keys to fake the code (Q-HA-20)")
			p.drop("reveal does not match commitment")
			return false
		}
		p.peerShare = &sh
	}
	return true
}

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
	if f.Kind == KindElect {
		// keepalive-dmzd's advert (R-ELECT-7) has its own boot and sequence per election: it must never touch this path's replay memory, or the
		// peer's next heartbeat would be dropped as a replay. The elector host reads these frames; a heartbeat path ignores them (not a drop).
		return false, false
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
		p.noteDrift(f, now) // R-HA-34: a peer beyond the window is exactly the one to measure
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
	p.noteDrift(f, now)
	if f.Kind == KindPairCommit || f.Kind == KindPairReveal {
		if !p.handlePair(f) {
			return false, false
		}
		p.haveBoot, p.peerNode, p.peerBoot, p.peerSeq, p.peerTS, p.peerLL = true, f.Node, f.Boot, f.Seq, f.TS, from
		return true, false
	}
	if f.Kind == KindBye {
		// contract 9.5, receive rule 1: only the boot of the last accepted heartbeat of a pinned peer; a knell of another incarnation is ignored and counted
		if !p.everSeen || !p.haveBoot || f.Node != p.peerNode || f.Boot != p.peerBoot || pairing.Check(p.cfg.Pin, p.peerPub) != pairing.Pinned {
			p.drop("bye from another boot, an unknown peer or an unpinned path")
			return false, false
		}
		p.bye = &ByeInfo{Role: f.Role, Epoch: f.Epoch, Why: f.Why, At: now}
		p.peerSeq, p.peerTS = f.Seq, f.TS
		return true, false
	}
	newBoot := p.haveBoot && f.Boot != p.peerBoot
	if f.Kind == KindHello {
		p.peerPub = f.Pub
		p.keyMismatch = false
	}
	p.haveBoot, p.peerNode, p.peerBoot, p.peerSeq, p.peerTS, p.peerLL = true, f.Node, f.Boot, f.Seq, f.TS, from
	if newBoot {
		p.bye = nil
	}
	if f.Kind == KindHeartbeat && p.bye == nil { // after a knell the same boot is still shutting down: its heartbeats are ignored
		p.lastSeen, p.everSeen = now, true
	}
	return true, f.Kind == KindHello
}

// noteDrift records the offset of one authenticated frame (R-HA-34); p.mu is held. A frame counts only if its sequence is newer than the last one read
// (same boot) or its timestamp is not older than the last (a new boot), so a captured old frame, replayed, is no reading. The one-way delay of a
// dedicated link is far below the one-second resolution of the timestamp, and a heartbeat has no answer to pair it with, so none is subtracted.
func (p *Path) noteDrift(f Frame, now time.Time) {
	if p.driftSeen {
		if f.Boot == p.driftBoot && f.Seq <= p.driftSeq {
			return
		}
		if f.Boot != p.driftBoot && f.TS < p.driftTS {
			return
		}
	}
	p.driftSeen, p.driftBoot, p.driftSeq, p.driftTS = true, f.Boot, f.Seq, f.TS
	nowf := float64(now.UnixNano()) / 1e9
	p.drift, _ = drift.Sample(p.drift, drift.FromSeconds(f.TS, nowf), nowf)
}

// Drift is the peer's clock offset read from this path's frames (R-HA-34), at the injected clock's now. Fresh is false until a frame was read.
func (p *Path) Drift() drift.View {
	p.mu.Lock()
	defer p.mu.Unlock()
	nowf := float64(p.cfg.Now().UnixNano()) / 1e9
	var v drift.View
	p.drift, v = drift.Tick(p.drift, nowf)
	return v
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
