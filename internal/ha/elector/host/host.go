// SPDX-License-Identifier: GPL-2.0-only

// Package host runs keepalive-dmzd's elections (internal/ha/elector) against the kernel and the network: the production host of
// docs/spec/ha-elector.md, as tests/elector/labd is the lab's. One goroutine owns every election: it delivers the frames that arrived before
// each tick (the core's host contract, R-ELECT-13), ticks every election, and carries out what the core returns in order. Everything the host
// touches is behind two small interfaces, Kernel (the VIPs, the announcement, the carrier) and Transport (one socket per path), so the logic is
// tested with fakes and the real implementations (netlink.go, arp.go, sock.go) with a namespace test.
//
// Several elections share the paths: split-ha will run one per slice (docs/dev/SPLIT-HA-ROUND1.md), each frame naming its election.
package host

import (
	"context"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/elector"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
)

// VIP is one address an election holds, on its device.
type VIP struct {
	Prefix netip.Prefix
	Dev    string
}

// Election is one election: a slice in split-ha.
type Election struct {
	Name     string
	Priority int   // base priority: 150 for the slices this node owns, 100 for the others (as R-SPLIT-4)
	VIPs     []VIP // added in this order, removed in reverse (R-ELECT-12)
}

// Path is one heartbeat path: a device and the peer's pinned link-local address on it (R-ELECT-21: a frame from any other source is dropped).
type Path struct {
	Dev  string
	Peer netip.Addr
	// HALink marks the direct HA cable, where no third party can send from the peer's address (Q-HA-54 B): there an advert of the pinned peer
	// that fails its MAC holds back a takeover; on a LAN it only raises the mismatch.
	HALink bool
}

// Config is the host's static part.
type Config struct {
	Node string // this node's id (its role name)
	Peer string // the peer's id
	Pair string // the pair's id in every frame (the first VRID, decimal)
	Key  []byte // the pair's sync key (R-ELECT-21)
	// PrevKey is the key before a rotation, accepted on receive besides Key (Q-HA-54 C), so a rotation done one node at a time never
	// mismatches. Frames are always signed with Key. Nil: none.
	PrevKey []byte
	// Mismatch is called on the loop for each advert of the pinned peer, from its pinned address, that fails its MAC with every key: the nodes
	// hold different keys (Q-HA-54 A). Nil: none.
	Mismatch       func(dev string)
	Paths          []Path
	Elections      []Election
	Preempt        bool
	PreemptDelay   time.Duration
	AdvertInterval time.Duration // default 1 s
	StateDir       string        // epoch.<election> files (a hint, Q-HA-52)
	// Inputs reads the conditions shared by every election (maintenance, WAN check, limiter); the host fills in the carrier. Nil: none.
	Inputs func() elector.Inputs
	// Notify runs the notify chain for one election's transition. The host calls it off the loop, in order per election, and never waits for
	// it (a notify script is not awaited, ha-elector.md section 2.1). Nil: none.
	Notify func(election string, st elector.State, reason string)
	// Held is called on the loop after an election's VIPs were added or removed, with the set of elections this node now holds (the default
	// route and the source address follow the held WAN VIP, step 5 of docs/dev/SPLIT-HA-ROUND1.md). Nil: none.
	Held func(held map[string]bool)
	Log  func(format string, a ...any)
	Now  func() time.Time // nil: time.Now
	// Granularity is the kernel's address lifetime unit (valid_lft counts whole seconds; default 1 s). A refresh whose lifetime is below it is
	// skipped, so the advert interval must leave a VIP lease (one dead interval less one advert, R-ELECT-13) of at least two units.
	Granularity time.Duration
}

// Kernel is what the host asks of the kernel.
type Kernel interface {
	// SetAddr adds or replaces the VIP with a finite lifetime (R-ELECT-13: the kernel removes it when the host stops refreshing it).
	SetAddr(v VIP, lifetime time.Duration) error
	DelAddr(v VIP) error
	// Announce sends the VIP's announcements (gratuitous ARP) on its schedule, off the loop; a later Announce or Cancel for the same VIP replaces it.
	Announce(v VIP)
	Cancel(v VIP)
	Carrier(dev string) bool
	// Links signals a carrier change (nil: polled at each tick).
	Links() <-chan struct{}
}

// Datagram is one received frame and where it came from.
type Datagram struct {
	From netip.Addr
	B    []byte
}

// Transport is one socket per path.
type Transport interface {
	Send(dev string, to netip.Addr, b []byte) error
	// Recv is the path's queue: bounded, its own per path, so a flood on one path never pushes another path's frames out (R-ELECT-21).
	Recv(dev string) <-chan Datagram
	// Wake signals that some path has a frame (capacity 1).
	Wake() <-chan struct{}
}

const (
	maxTick  = 100 * time.Millisecond // the tick is a tenth of the advert interval, at most this: an advert is never late by more than a tick
	maxDrain = 256                    // per path and pass: a flooded queue is never empty, and an unbounded drain would starve the tick
)

type election struct {
	spec        Election
	m           *elector.Machine
	held        bool
	lastRefresh time.Time
	persist     func(uint64)
	closeEpoch  func() // stops the epoch writer after its last write (bounded): Run returns with no write pending
	notify      chan notice
	replay      map[string]*seen // per path
}

type notice struct {
	st     elector.State
	reason string
}

type seen struct {
	boot, seq uint64
	ts        int64
}

// Host runs the elections.
type Host struct {
	tick  time.Duration
	cfg   Config
	k     Kernel
	tr    Transport
	t0    time.Time
	els   []*election
	byNm  map[string]*election
	dmu   sync.Mutex
	drops map[string]int // frames refused, by reason
}

// New builds a host. It touches nothing until Run.
func New(cfg Config, k Kernel, tr Transport) *Host {
	if cfg.AdvertInterval == 0 {
		cfg.AdvertInterval = time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Granularity == 0 {
		cfg.Granularity = time.Second
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	h := &Host{tick: min(maxTick, cfg.AdvertInterval/10), cfg: cfg, k: k, tr: tr, byNm: map[string]*election{}, drops: map[string]int{}}
	boot := uint64(cfg.Now().UnixNano()) | 1
	for i, e := range cfg.Elections {
		ecfg := elector.Config{ID: cfg.Node, Peers: []string{cfg.Peer}, Priority: e.Priority, Preempt: cfg.Preempt, PreemptDelay: cfg.PreemptDelay,
			AdvertInterval: cfg.AdvertInterval, Epoch: readEpoch(cfg.StateDir, e.Name), Floor: wallFloor}
		el := &election{spec: e, m: elector.New(ecfg, boot+uint64(2*i)), notify: make(chan notice, 64), replay: map[string]*seen{}}
		el.persist, el.closeEpoch = epochWriter(cfg.StateDir, e.Name, cfg.Log)
		h.els = append(h.els, el)
		h.byNm[e.Name] = el
	}
	return h
}

func (h *Host) now() time.Duration { return h.cfg.Now().Sub(h.t0) }

// Run removes stale VIPs, starts every election and runs until ctx ends; then it stops every election cleanly (a STOP advert, then the VIPs
// removed, R-ELECT-11) and returns.
func (h *Host) Run(ctx context.Context) {
	h.t0 = h.cfg.Now()
	for _, el := range h.els {
		for i := len(el.spec.VIPs) - 1; i >= 0; i-- { // R-ELECT-12: no VIP on a node that is not MASTER, also after a crash
			h.k.DelAddr(el.spec.VIPs[i])
		}
	}
	var nw sync.WaitGroup
	for _, el := range h.els {
		nw.Add(1)
		go func(el *election) { defer nw.Done(); h.notifier(el) }(el)
		// R-ELECT-19: a node starts in BACKUP and says so, as keepalived's notify_backup at start did: a slice this node carried
		// before a restart must not keep its MASTER record (bed S1, 2026-12-12: `ha status` said the peer's slice was carried here)
		el.notify <- notice{elector.Backup, "start"}
	}
	in := h.inputs
	for _, el := range h.els {
		h.exec(el, el.m.Start(h.now(), in(el)))
	}
	cur := map[string]elector.Inputs{}
	for _, el := range h.els {
		cur[el.spec.Name] = in(el)
	}
	next := h.cfg.Now().Add(h.tick)
	timer := time.NewTimer(h.tick)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			for _, el := range h.els {
				h.exec(el, el.m.Shutdown(h.now()))
			}
			for _, el := range h.els {
				close(el.notify) // the notifier runs the queued STOP, then ends
				el.closeEpoch()
			}
			done := make(chan struct{})
			go func() { nw.Wait(); close(done) }()
			select { // a hung notify script must not hold up the stop
			case <-done:
			case <-time.After(notifyStopWait):
				h.cfg.Log("elector: a notify script still runs at the stop; not waited for")
			}
			return
		case <-h.tr.Wake():
		case <-h.k.Links():
			for _, el := range h.els { // a carrier change is acted on at once, not at the next tick
				if n := in(el); n != cur[el.spec.Name] {
					cur[el.spec.Name] = n
					h.exec(el, el.m.SetInputs(h.now(), n))
				}
			}
		case <-timer.C:
		}
		h.drain()
		if h.cfg.Now().Before(next) {
			timer.Reset(time.Until(next))
			continue
		}
		next = next.Add(h.tick)
		if h.cfg.Now().After(next) { // the host did not run for a while: one tick now, not one per missed tick
			next = h.cfg.Now().Add(h.tick)
		}
		for _, el := range h.els {
			if n := in(el); n != cur[el.spec.Name] {
				cur[el.spec.Name] = n
				h.exec(el, el.m.SetInputs(h.now(), n))
			}
			h.exec(el, el.m.Tick(h.now()))
		}
		timer.Reset(time.Until(next))
	}
}

// inputs are the shared inputs plus this election's carrier (R-ELECT-16): FAULT when a device of its VIPs has no carrier, or when every path
// has none (one path that is up keeps a way to hear the peer).
func (h *Host) inputs(el *election) elector.Inputs {
	var in elector.Inputs
	if h.cfg.Inputs != nil {
		in = h.cfg.Inputs()
	}
	for _, v := range el.spec.VIPs {
		if !h.k.Carrier(v.Dev) {
			in.CarrierDown = true
			return in
		}
	}
	if len(h.cfg.Paths) > 0 {
		in.CarrierDown = true
		for _, p := range h.cfg.Paths {
			if h.k.Carrier(p.Dev) {
				in.CarrierDown = false
				break
			}
		}
	}
	return in
}

// drain delivers every frame already queued, at most maxDrain per path.
func (h *Host) drain() {
	for _, p := range h.cfg.Paths {
		q := h.tr.Recv(p.Dev)
	path:
		for i := 0; i < maxDrain; i++ {
			select {
			case d := <-q:
				h.receive(p, d)
			default:
				break path
			}
		}
	}
}

func (h *Host) drop(why string) { h.dmu.Lock(); h.drops[why]++; h.dmu.Unlock() }

// Drops is a copy of the refused-frame counters by reason (for status and tests).
func (h *Host) Drops() map[string]int {
	h.dmu.Lock()
	defer h.dmu.Unlock()
	m := map[string]int{}
	for k, v := range h.drops {
		m[k] = v
	}
	return m
}

// receive checks one frame (R-ELECT-21) and hands its advert to its election.
func (h *Host) receive(p Path, d Datagram) {
	f, err := ll.Decode(h.cfg.Key, d.B)
	if err != nil && h.cfg.PrevKey != nil {
		if g, perr := ll.Decode(h.cfg.PrevKey, d.B); perr == nil { // Q-HA-54 C: the key before a rotation
			f, err = g, nil
		}
	}
	if err != nil {
		h.drop(err.Error())
		h.mismatch(p, d, err)
		return
	}
	if f.Kind != ll.KindElect {
		return // a heartbeat or hello of the guard on a shared port: not ours, not a drop
	}
	switch {
	case f.Node == h.cfg.Node:
		return
	case p.Peer.IsValid() && d.From.WithZone("") != p.Peer.WithZone(""):
		h.drop("source is not the pinned peer")
		return
	case f.Node != h.cfg.Peer:
		h.drop("unknown node")
		return
	case f.Pair != h.cfg.Pair || f.Iface != p.Dev:
		h.drop("pair or interface mismatch")
		return
	case math.Abs(float64(h.cfg.Now().Unix()-f.TS)) > ha.ReplayWindow:
		h.drop("stale timestamp")
		return
	}
	el := h.byNm[f.El]
	if el == nil {
		h.drop("unknown election")
		return
	}
	s := el.replay[p.Dev]
	if s != nil {
		if f.Boot == s.boot && f.Seq <= s.seq {
			h.drop("replayed sequence")
			return
		}
		if f.Boot != s.boot && f.TS < s.ts {
			h.drop("replayed boot")
			return
		}
	}
	el.replay[p.Dev] = &seen{f.Boot, f.Seq, f.TS}
	adv := elector.Advert{From: f.Node, State: elector.State(f.St), Priority: f.Pri, Epoch: f.EEp, Preempt: f.Pre, Boot: f.Boot, Seq: f.Seq, Hears: f.Hears}
	h.exec(el, el.m.Recv(h.now(), p.Dev, adv))
}

// mismatch handles a frame that failed its MAC (Q-HA-54): from the pinned peer's address, an election advert of the peer's id for this pair and
// path means the nodes hold different keys. It is reported (A); on the HA link only, its advert holds back a takeover (B, elector.HeardUnverified).
// The content of such a frame is never trusted for anything else.
func (h *Host) mismatch(p Path, d Datagram, err error) {
	if err.Error() != "bad signature" || !p.Peer.IsValid() || d.From.WithZone("") != p.Peer.WithZone("") {
		return
	}
	f, perr := ll.Peek(d.B)
	if perr != nil || f.Kind != ll.KindElect || f.Node != h.cfg.Peer || f.Pair != h.cfg.Pair || f.Iface != p.Dev {
		return
	}
	if h.cfg.Mismatch != nil {
		h.cfg.Mismatch(p.Dev)
	}
	if !p.HALink || math.Abs(float64(h.cfg.Now().Unix()-f.TS)) > ha.ReplayWindow {
		return
	}
	if el := h.byNm[f.El]; el != nil {
		adv := elector.Advert{From: f.Node, State: elector.State(f.St), Priority: f.Pri, Epoch: f.EEp, Preempt: f.Pre, Boot: f.Boot, Seq: f.Seq, Hears: f.Hears}
		h.exec(el, el.m.HeardUnverified(h.now(), adv))
	}
}

// lifetime is a kernel address lifetime for a deadline on the core's clock, computed at the moment of the call (R-ELECT-13), rounded down to the
// kernel's unit (valid_lft counts in seconds).
func (h *Host) lifetime(until time.Duration) time.Duration {
	return (until - h.now()).Truncate(h.cfg.Granularity)
}

func (h *Host) exec(el *election, acts []elector.Action) {
	for _, a := range acts {
		switch a.Kind {
		case elector.ActSend:
			h.send(el, a.Advert)
		case elector.ActPersistEpoch:
			el.persist(a.Epoch)
		case elector.ActAddVIPs:
			lt := max(h.lifetime(a.Until), h.cfg.Granularity)
			for _, v := range el.spec.VIPs {
				if err := h.k.SetAddr(v, lt); err != nil {
					h.cfg.Log("elector %s: add %s on %s: %v", el.spec.Name, v.Prefix, v.Dev, err)
				}
			}
			el.lastRefresh = h.cfg.Now()
			h.cfg.Log("elector %s: VIPs added (epoch %d): %s", el.spec.Name, a.Epoch, a.Reason)
			h.setHeld(el, true)
		case elector.ActRefreshVIPs:
			if h.cfg.Now().Sub(el.lastRefresh) < h.cfg.Granularity/2 { // a refresh more often than half the kernel's unit changes nothing
				continue
			}
			lt := h.lifetime(a.Until)
			if lt < h.cfg.Granularity { // a deadline already past is no refresh: the lapsed master steps down in the core
				continue
			}
			for _, v := range el.spec.VIPs {
				if err := h.k.SetAddr(v, lt); err != nil {
					h.cfg.Log("elector %s: refresh %s on %s: %v", el.spec.Name, v.Prefix, v.Dev, err)
				}
			}
			el.lastRefresh = h.cfg.Now()
		case elector.ActRemoveVIPs:
			for i := len(el.spec.VIPs) - 1; i >= 0; i-- {
				v := el.spec.VIPs[i]
				h.k.Cancel(v)
				if err := h.k.DelAddr(v); err != nil && !strings.Contains(err.Error(), "cannot assign") {
					h.cfg.Log("elector %s: remove %s on %s: %v", el.spec.Name, v.Prefix, v.Dev, err)
				}
			}
			h.cfg.Log("elector %s: VIPs removed: %s", el.spec.Name, a.Reason)
			h.setHeld(el, false)
		case elector.ActAnnounce:
			for _, v := range el.spec.VIPs {
				h.k.Announce(v)
			}
		case elector.ActNotify:
			h.cfg.Log("elector %s: %s (%s, epoch %d)", el.spec.Name, a.State, a.Reason, el.m.Epoch())
			select {
			case el.notify <- notice{a.State, a.Reason}:
			default:
				h.cfg.Log("elector %s: notify queue full, %s not run", el.spec.Name, a.State)
			}
		}
	}
}

func (h *Host) setHeld(el *election, held bool) {
	if el.held == held {
		return
	}
	el.held = held
	if h.cfg.Held != nil {
		h.cfg.Held(h.HeldSet())
	}
}

// HeldSet is the set of elections whose VIPs this node holds. Loop only.
func (h *Host) HeldSet() map[string]bool {
	m := map[string]bool{}
	for _, el := range h.els {
		if el.held {
			m[el.spec.Name] = true
		}
	}
	return m
}

func (h *Host) send(el *election, adv elector.Advert) {
	ts := h.cfg.Now().Unix()
	for _, p := range h.cfg.Paths {
		f := ll.Frame{Kind: ll.KindElect, Node: h.cfg.Node, Pair: h.cfg.Pair, Iface: p.Dev, Boot: adv.Boot, Seq: adv.Seq, TS: ts,
			El: el.spec.Name, St: int(adv.State), Pri: adv.Priority, EEp: adv.Epoch, Pre: adv.Preempt, Hears: adv.Hears}
		if err := h.tr.Send(p.Dev, p.Peer, ll.Encode(h.cfg.Key, f)); err != nil {
			h.drop("send " + p.Dev)
		}
	}
}

func (h *Host) notifier(el *election) {
	for n := range el.notify {
		if h.cfg.Notify != nil {
			h.cfg.Notify(el.spec.Name, n.st, n.reason)
		}
	}
}

// notifyStopWait bounds the wait for the STOP notify at the stop of the host.
const notifyStopWait = 5 * time.Second

func epochFile(dir, name string) string { return filepath.Join(dir, "epoch."+name) }

func readEpoch(dir, name string) uint64 {
	if dir == "" {
		return 0
	}
	b, err := os.ReadFile(epochFile(dir, name))
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// epochWriter writes the epoch file off the loop (Q-HA-52 B, R-ELECT-9): the loop hands over the newest epoch and never waits; a write stuck on a
// hung disk only delays the hint, and a newer epoch replaces the one still waiting. The close function ends the writer once the waiting epoch is written,
// waiting at most epochCloseWait (a hung disk must not hold up the stop).
func epochWriter(dir, name string, logf func(string, ...any)) (func(uint64), func()) {
	if dir == "" {
		return func(uint64) {}, func() {}
	}
	ch, done := make(chan uint64, 1), make(chan struct{})
	var once sync.Once
	closer := func() {
		once.Do(func() { close(ch) })
		select {
		case <-done:
		case <-time.After(epochCloseWait):
		}
	}
	go func() {
		defer close(done)
		for n := range ch {
			tmp := epochFile(dir, name) + ".tmp"
			err := os.WriteFile(tmp, []byte(strconv.FormatUint(n, 10)+"\n"), 0o600)
			if err == nil {
				err = os.Rename(tmp, epochFile(dir, name))
			}
			if err != nil {
				logf("elector %s: epoch file not written: %v", name, err)
			}
		}
	}()
	return func(n uint64) {
		for {
			select {
			case ch <- n:
				return
			default:
			}
			select {
			case <-ch:
			default:
			}
		}
	}, closer
}

// epochCloseWait bounds the wait for the last epoch write at the stop.
const epochCloseWait = 2 * time.Second

// wallFloor is the wall clock as an epoch: milliseconds since 2026-01-01 UTC (Q-HA-52 B).
func wallFloor() uint64 {
	return uint64(time.Since(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Milliseconds())
}
