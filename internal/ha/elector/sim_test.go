// SPDX-License-Identifier: GPL-2.0-only

package elector

import (
	"fmt"
	"math/rand"
	"sort"
	"time"
)

// The simulator (docs/dev/ELECTOR-TORTURE.md, layer 1): N machines on a virtual clock, M paths between every pair with per-direction loss,
// duplication, delay and reordering, process crashes (also between two actions of one transition), pauses, clean stops, input flaps, replayed and
// forged adverts, clock-rate skew; the VIPs are kernel address lifetimes that the host refreshes; a referee samples who holds a VIP every 10 ms.

const step = 10 * time.Millisecond

type link struct {
	loss, dup  float64
	dmin, dmax time.Duration
	down       bool
}

type lkey struct{ from, to, path string }

type pending struct {
	at   time.Duration
	to   string
	path string
	adv  Advert
}

type pendingWrite struct {
	at time.Duration
	ep uint64
}

type node struct {
	id         string
	cfg        Config
	m          *Machine
	up, paused bool
	pauseUntil time.Duration
	restartAt  time.Duration
	epochFile  uint64
	fileWrites []pendingWrite // epoch-file writes in flight (the host writes in the background; a crash loses them)
	wallOff    time.Duration  // this node's wall clock minus the true time (NTP error)
	vip        bool
	vipUntil   time.Duration
	maxVipEp   uint64
	in         Inputs
	nextTick   time.Duration
	rate       float64 // local clock rate
	boots      uint64
	held       []pending // delivered when a paused node resumes
	// starvation (CPU-starved host, lab scenario cpu-cap, 2026-12-10): until starveUntil the node runs only once every starvePeriod; at each run
	// it takes its datagrams first (the host contract: everything that arrived before a Tick is delivered before it), then ticks, and applies
	// at most one action: each host action (an exec, a netlink call) costs a whole period, so a refresh can land long after the advert before it.
	starveUntil  time.Duration
	starvePeriod time.Duration
	nextRun      time.Duration
	backlog      []Action
	starveBatch  bool // the host makes its calls in-process (netlink, a socket): a whole batch costs one run, not one run per action
}

type world struct {
	rng        *rand.Rand
	now        time.Duration
	nodes      []*node
	byID       map[string]*node
	links      map[lkey]*link
	paths      []string
	q          []pending
	history    []pending
	mut        mutation
	crashP     float64
	epochLoss  bool // a restart may lose the epoch file (the "disk wiped" case); the clock floor still keeps S2 (Q-HA-52 B)
	slowDisk   bool // epoch-file writes take up to 30 s to land (a hung disk), so a crash often loses them
	dropPaused bool // a paused node's incoming datagrams are lost instead of held
	viol       []string
	// the referee
	warm     time.Duration
	dual     time.Duration
	none     time.Duration
	dualRun  time.Duration
	maxDual  time.Duration
	noneRun  time.Duration
	maxNone  time.Duration
	holders  int
	lastChg  time.Duration
	transits int
}

func newWorld(seed int64, n int, paths int, mut mutation, prio []int, preempt bool, pdelay time.Duration) *world {
	w := &world{rng: rand.New(rand.NewSource(seed)), byID: map[string]*node{}, links: map[lkey]*link{}, mut: mut}
	for i := 0; i < paths; i++ {
		w.paths = append(w.paths, fmt.Sprintf("p%d", i))
	}
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("n%d", i)
	}
	for i, id := range ids {
		var peers []string
		for _, o := range ids {
			if o != id {
				peers = append(peers, o)
			}
		}
		nd := &node{id: id, rate: 1 + (w.rng.Float64()-0.5)*0.04, up: true, wallOff: time.Duration(w.rng.Intn(2000)-1000) * time.Millisecond,
			cfg: Config{ID: id, Peers: peers, Priority: prio[i], Preempt: preempt, PreemptDelay: pdelay}}
		w.nodes = append(w.nodes, nd)
		w.byID[id] = nd
	}
	for _, a := range ids {
		for _, b := range ids {
			if a != b {
				for _, p := range w.paths {
					w.links[lkey{a, b, p}] = &link{dmin: time.Millisecond, dmax: 15 * time.Millisecond}
				}
			}
		}
	}
	w.warm = 40 * time.Second
	return w
}

func (w *world) local(n *node) time.Duration { return time.Duration(float64(w.now) * n.rate) }

// wall is the node's wall clock as an epoch floor (milliseconds since a fixed point): a year in, its local rate, its NTP offset. The rates
// (2 % apart) and offsets (1 s) keep the nodes within a few seconds of each other over a run, inside the startup grace (Q-HA-52 B's premise).
func (w *world) wall(n *node) uint64 {
	return uint64(31_536_000_000 + (w.local(n)+n.wallOff)/time.Millisecond)
}

func (w *world) violate(f string, a ...any) {
	if len(w.viol) < 20 {
		w.viol = append(w.viol, fmt.Sprintf("t=%v: ", w.now)+fmt.Sprintf(f, a...))
	}
}

func (w *world) startNode(n *node, startNow bool) {
	cfg := n.cfg
	cfg.Epoch = n.epochFile
	cfg.Floor = func() uint64 { return w.wall(n) }
	n.boots++
	n.m = New(cfg, uint64(w.rng.Int63())|1)
	n.m.mut = w.mut
	n.up, n.paused = true, false
	n.backlog = nil
	n.vip = false // the host removes stale VIPs when it starts
	n.nextTick = w.now + time.Duration(w.rng.Intn(100))*time.Millisecond
	w.apply(n, n.m.Start(w.local(n), n.in))
}

func (w *world) crash(n *node) {
	n.up = false
	n.backlog = nil    // what the dead process had not yet done dies with it
	n.fileWrites = nil // and so do its background writes
	n.restartAt = w.now + 100*time.Millisecond + time.Duration(w.rng.Intn(8000))*time.Millisecond
}

func (w *world) apply(n *node, acts []Action) {
	if w.now < n.starveUntil {
		n.backlog = append(n.backlog, acts...)
		return
	}
	if len(n.backlog) > 0 { // a host runs its actions in order: what a starvation left pending goes first
		acts = append(n.backlog, acts...)
		n.backlog = nil
	}
	w.applyNow(n, acts)
}

// starvedRun is one run of a starved node, a host loop that finishes a batch before it steps again: with nothing pending, its held datagrams
// and a Tick make the next batch; then one action of the batch.
func (w *world) starvedRun(n *node) {
	if len(n.backlog) == 0 {
		for _, p := range n.held {
			n.backlog = append(n.backlog, n.m.Recv(w.local(n), p.path, p.adv)...)
		}
		n.held = nil
		n.backlog = append(n.backlog, n.m.Tick(w.local(n))...)
	}
	if n.starveBatch {
		b := n.backlog
		n.backlog = nil
		w.applyNow(n, b)
	} else if len(n.backlog) > 0 {
		a := n.backlog[0]
		n.backlog = n.backlog[1:]
		w.applyNow(n, []Action{a})
	}
}

func (w *world) applyNow(n *node, acts []Action) {
	for i, a := range acts {
		switch a.Kind {
		case ActSend:
			for _, o := range w.nodes {
				if o == n {
					continue
				}
				for _, p := range w.paths {
					l := w.links[lkey{n.id, o.id, p}]
					if l.down || w.rng.Float64() < l.loss {
						continue
					}
					c := 1
					if w.rng.Float64() < l.dup {
						c = 2
					}
					for k := 0; k < c; k++ {
						d := l.dmin
						if l.dmax > l.dmin {
							d += time.Duration(w.rng.Int63n(int64(l.dmax - l.dmin)))
						}
						pe := pending{at: w.now + d, to: o.id, path: p, adv: a.Advert}
						w.q = append(w.q, pe)
						if len(w.history) < 4000 {
							w.history = append(w.history, pe)
						}
					}
				}
			}
		case ActPersistEpoch: // in the background: lands later, or never if the node crashes first
			d := time.Duration(w.rng.Intn(500)) * time.Millisecond
			if w.slowDisk {
				d = time.Duration(w.rng.Intn(30000)) * time.Millisecond
			}
			n.fileWrites = append(n.fileWrites, pendingWrite{at: w.now + d, ep: a.Epoch})
		case ActAddVIPs:
			if a.Epoch <= n.maxVipEp { // S2, whether the file kept up or not (Q-HA-52 B)
				w.violate("%s becomes master at epoch %d, not above its earlier %d (file %d)", n.id, a.Epoch, n.maxVipEp, n.epochFile)
			}
			if a.Epoch > n.maxVipEp {
				n.maxVipEp = a.Epoch
			}
			n.vip, n.vipUntil = true, w.vipDeadline(n, a)
			w.transits++
		case ActRefreshVIPs:
			if until := w.vipDeadline(n, a); until > w.now {
				n.vip, n.vipUntil = true, until
			}
		case ActRemoveVIPs:
			n.vip = false
		}
		if i < len(acts)-1 && w.rng.Float64() < w.crashP {
			w.crash(n)
			return
		}
	}
}

// vipDeadline is when the kernel removes the VIPs after this add or refresh: the action's Until (the node's clock), as the host sets it.
// Without an Until (the core before 2026-12-10) the host gives a full VIPLifetime from the moment it applies the action.
func (w *world) vipDeadline(n *node, a Action) time.Duration {
	if a.Until == 0 {
		return w.now + n.m.VIPLifetime()
	}
	return w.now + time.Duration(float64(a.Until-w.local(n))/n.rate)
}

func (w *world) deliver() {
	sort.SliceStable(w.q, func(i, j int) bool { return w.q[i].at < w.q[j].at })
	k := 0
	for ; k < len(w.q) && w.q[k].at <= w.now; k++ {
		p := w.q[k]
		n := w.byID[p.to]
		switch {
		case !n.up:
		case n.paused || w.now < n.starveUntil:
			if !w.dropPaused {
				n.held = append(n.held, p)
			}
		default:
			w.apply(n, n.m.Recv(w.local(n), p.path, p.adv))
		}
	}
	w.q = w.q[k:]
}

func (w *world) tick() {
	w.now += step
	w.deliver()
	for _, n := range w.nodes {
		k := 0
		for _, fw := range n.fileWrites {
			if fw.at <= w.now {
				n.epochFile = max(n.epochFile, fw.ep)
			} else {
				n.fileWrites[k] = fw
				k++
			}
		}
		n.fileWrites = n.fileWrites[:k]
		if !n.up {
			if w.now >= n.restartAt {
				if w.epochLoss && w.rng.Intn(3) == 0 {
					n.epochFile = 0
				}
				w.startNode(n, true)
			}
			continue
		}
		if w.now < n.starveUntil {
			if w.now >= n.nextRun {
				n.nextRun = w.now + n.starvePeriod
				w.starvedRun(n)
			}
			continue
		}
		if len(n.backlog) > 0 {
			b := n.backlog
			n.backlog = nil
			w.applyNow(n, b)
		}
		if n.paused {
			if w.now < n.pauseUntil {
				continue
			}
			n.paused = false
		}
		for _, p := range n.held { // after a pause or a starvation: what arrived meanwhile is read before the next tick (the host contract)
			w.apply(n, n.m.Recv(w.local(n), p.path, p.adv))
		}
		n.held = nil
		if w.now >= n.nextTick {
			n.nextTick += 100 * time.Millisecond
			w.apply(n, n.m.Tick(w.local(n)))
		}
	}
	for _, n := range w.nodes {
		if n.vip && w.now > n.vipUntil {
			n.vip = false // the kernel removes an address whose lifetime ran out
		}
		if n.vip && n.up && !n.paused && w.now >= n.starveUntil && len(n.backlog) == 0 && n.m.State() != Master {
			w.violate("%s holds the VIPs in state %s", n.id, n.m.State())
		}
	}
	h := 0
	for _, n := range w.nodes {
		if n.vip {
			h++
		}
	}
	if h != w.holders {
		w.holders, w.lastChg = h, w.now
	}
	if w.now >= w.warm {
		if h >= 2 {
			w.dual += step
			w.dualRun += step
			if w.dualRun > w.maxDual {
				w.maxDual = w.dualRun
			}
		} else {
			w.dualRun = 0
		}
		if h == 0 {
			w.none += step
			w.noneRun += step
			if w.noneRun > w.maxNone {
				w.maxNone = w.noneRun
			}
		} else {
			w.noneRun = 0
		}
	}
}

func (w *world) run(d time.Duration) {
	end := w.now + d
	for w.now < end {
		w.tick()
	}
}

func (w *world) startAll() {
	for _, n := range w.nodes {
		w.startNode(n, true)
	}
}

// setPath sets one direction of one path.
func (w *world) setPath(from, to, path string, f func(*link)) { f(w.links[lkey{from, to, path}]) }

func (w *world) setAll(f func(*link)) {
	for _, l := range w.links {
		f(l)
	}
}

func (w *world) heal() {
	w.setAll(func(l *link) { *l = link{dmin: time.Millisecond, dmax: 15 * time.Millisecond} })
	for _, n := range w.nodes {
		n.in = Inputs{}
		if n.starveUntil > w.now {
			n.starveUntil = w.now
		}
		if n.up {
			if n.paused {
				n.pauseUntil = w.now
			}
			w.apply(n, n.m.SetInputs(w.local(n), n.in))
		} else {
			n.restartAt = w.now
		}
	}
}

// holder returns the one node with the VIPs, or nil.
func (w *world) holder() *node {
	var h *node
	for _, n := range w.nodes {
		if n.vip {
			if h != nil {
				return nil
			}
			h = n
		}
	}
	return h
}

// converged checks the end state after the faults stop and the world is calm.
func (w *world) converged(preempt bool) []string {
	var out []string
	h := w.holder()
	if h == nil {
		out = append(out, fmt.Sprintf("no single VIP holder after the calm (holders=%d)", w.holders))
		return out
	}
	if h.m.State() != Master {
		out = append(out, h.id+" holds the VIPs but is "+h.m.State().String())
	}
	masters := 0
	for _, n := range w.nodes {
		if n.up && n.m.State() == Master {
			masters++
		}
	}
	if masters != 1 {
		out = append(out, fmt.Sprintf("%d machines are MASTER after the calm", masters))
	}
	if w.now-w.lastChg < 15*time.Second {
		out = append(out, "the VIP holder changed in the last 15 s of the calm")
	}
	if preempt {
		best := w.nodes[0]
		for _, n := range w.nodes {
			if outranks(n.cfg.Priority, n.id, best.cfg.Priority, best.id) {
				best = n
			}
		}
		if h != best {
			out = append(out, fmt.Sprintf("preempt is on, %s is best ranked, %s holds the VIPs", best.id, h.id))
		}
	}
	return out
}
