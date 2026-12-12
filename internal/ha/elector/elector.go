// SPDX-License-Identifier: GPL-2.0-only

// Package elector is the election core of keepalive-dmzd: a pure state machine, a function of (state, event, now) with a caller-supplied
// monotonic clock. It does no I/O. A host (the guard) feeds it received adverts, ticks and input changes and carries out the actions it returns,
// in order; the order is part of the contract (the VIPs are added before the announcement; the epoch file is a hint written last, which nothing waits for). The simulator in this package's tests drives it
// through faults the real network produces.
//
// The design is in docs/spec/ha-elector.md (planned). This package is not wired into the guard yet.
package elector

import (
	"sort"
	"time"
)

// State is the VRRP-style state the rest of dmzd already reads.
type State int

const (
	Init State = iota
	Backup
	Master
	Fault
	Stop
)

func (s State) String() string {
	return [...]string{"INIT", "BACKUP", "MASTER", "FAULT", "STOP"}[s]
}

// Priority terms (the arithmetic of the pair's existing priorities: base 150 or 100, maintenance -80, WAN check -60).
const (
	MaintWeight = 80
	WANWeight   = 60
)

// maxEpochJump bounds how far above its own epoch an advert may claim to be; a larger jump is a corrupt or hostile frame and is dropped. Epochs
// carry a millisecond clock floor (Config.Floor), so a node whose epoch file says 7 must still accept a peer at some 10^10: the bound is wide.
const maxEpochJump = 1 << 48

// Config is the static part of a node's election.
type Config struct {
	ID             string        // this node's id (its role name)
	Peers          []string      // every other node of the group
	Priority       int           // base priority
	Preempt        bool          // a higher-ranked healthy node takes MASTER from a lower-ranked one
	PreemptDelay   time.Duration // how long it must have outranked the master before it acts
	AdvertInterval time.Duration // default 1 s
	DeadFactor     int           // adverts missed before a peer is dead, default 3
	StartupGrace   time.Duration // how long a starting node only listens, default three dead intervals
	Epoch          uint64        // the epoch file's value at start: a hint, one more floor (Q-HA-52)
	// Floor, if set, is the wall clock as an epoch (milliseconds since 2026-01-01 UTC): a transition into MASTER takes an epoch at least this,
	// so a node that restarts without its epoch file (or with a stale one) still moves forward, provided the nodes' clocks agree within the
	// startup grace (Q-HA-52 B). Nil: no floor (tests).
	Floor func() uint64
}

// Inputs are the tracked conditions the host reads (maintenance file, WAN check, carrier, the role-rate limiter).
type Inputs struct {
	Maintenance bool // weight -80, and a MASTER steps down for a healthy better-ranked backup
	WANDown     bool // weight -60
	CarrierDown bool // FAULT
	LimiterHeld bool // the role limiter has tripped: no new transition into MASTER (a yield for safety is still made)
}

// Advert is what a node tells the others, on every path, inside the signed frame.
type Advert struct {
	From     string
	State    State
	Priority int // effective; 0 in FAULT
	Epoch    uint64
	Preempt  bool
	Boot     uint64   // random per start of the sender
	Seq      uint64   // increasing per sender and boot; the same advert carries the same Seq on every path
	Hears    []string // the peers the sender currently considers alive: how a node learns that its own adverts are not getting through
}

// Kind of an Action.
type Kind int

const (
	ActSend         Kind = iota // send Advert on every path
	ActPersistEpoch             // write Epoch to the epoch file in the background: a hint for the next start; nothing waits for it (Q-HA-52)
	ActAddVIPs                  // add the VIPs (with a finite lifetime)
	ActRefreshVIPs              // extend the VIPs' lifetime
	ActRemoveVIPs
	ActAnnounce // gratuitous ARP and unsolicited NA
	ActNotify   // run the notify chain with State
)

// Action is one thing the host does, in the order returned.
type Action struct {
	Kind   Kind
	Advert Advert
	Epoch  uint64
	State  State
	Reason string
	// Until (ActAddVIPs, ActRefreshVIPs): the time on this machine's clock by which the VIPs must be gone unless refreshed again. The host
	// sets the kernel lifetime from it at the moment it makes the call (the VIP lease of docs/spec/ha-elector.md), not a fixed lifetime from whenever it gets round to it.
	Until time.Duration
}

type peerView struct {
	last    Advert
	heard   map[string]time.Duration // per path
	boot    uint64
	seq     uint64
	seqAt   time.Duration // when this Seq was first received
	stopped bool
	// Q-HA-54 B: the last advert of this peer that failed its MAC on a path where its source cannot be forged (the HA link), and when
	unverified    Advert
	unverifiedAt  time.Duration
	hasUnverified bool
}

type mutation int

const (
	mutNone           mutation = iota
	mutNoFloor                 // no clock floor: a transition takes the epoch file's or the peers' epoch plus one only
	mutNeverDead               // a peer is never declared dead
	mutNoYield                 // a MASTER ignores a higher-ranked MASTER
	mutNoStall                 // a resumed, stalled MASTER keeps its VIPs and its belief
	mutNoGrace                 // no startup grace
	mutIgnoreEpoch             // contention compares priority only
	mutNoSeq                   // stale and duplicate adverts are processed
	mutNoStopAdvert            // a clean stop does not tell the peer
	mutRefreshFromNow          // a refresh gives the VIPs a full lifetime from now, not from the last advert sent (the core before 2026-12-10)
)

// Machine is one node's elector. Methods are not safe for concurrent use.
type Machine struct {
	cfg      Config
	dead     time.Duration
	grace    time.Duration
	state    State
	epoch    uint64 // the highest epoch seen or taken
	masterEp uint64 // the epoch this node became MASTER with; what a MASTER advertises and defends
	startAt  time.Duration
	lastStep time.Duration
	lastSend time.Duration
	sent     bool
	burst    int // extra adverts still to send after taking MASTER (R-ELECT-27)
	seq      uint64
	boot     uint64
	in       Inputs
	peers    map[string]*peerView
	outSince time.Duration
	outing   bool
	contend  map[string]time.Duration // since when a peer MASTER that does not hear us has been contending
	lapsedTo time.Duration            // until when this node ranks lowest: its VIP lease lapsed (a starved host), see stall
	mut      mutation                 // test hook: a deliberately broken variant, to prove the suite catches it
}

// New returns a machine in INIT. boot must differ on every start of the process.
func New(cfg Config, boot uint64) *Machine {
	if cfg.AdvertInterval <= 0 {
		cfg.AdvertInterval = time.Second
	}
	if cfg.DeadFactor <= 0 {
		cfg.DeadFactor = 3
	}
	dead := time.Duration(cfg.DeadFactor) * cfg.AdvertInterval
	if cfg.StartupGrace <= 0 {
		cfg.StartupGrace = 3 * dead
	}
	m := &Machine{cfg: cfg, dead: dead, grace: cfg.StartupGrace, epoch: cfg.Epoch, boot: boot, peers: map[string]*peerView{}, contend: map[string]time.Duration{}}
	return m
}

// State, Epoch and Priority report the machine.
func (m *Machine) State() State  { return m.state }
func (m *Machine) Epoch() uint64 { return m.epoch }

// Priority is the effective priority: base minus the weights; 0 in FAULT.
func (m *Machine) Priority() int {
	if m.state == Fault || m.in.CarrierDown {
		return 0
	}
	p := m.cfg.Priority
	if m.in.Maintenance {
		p -= MaintWeight
	}
	if m.in.WANDown {
		p -= WANWeight
	}
	if m.lapsedTo != 0 {
		p = min(p, 1) // lowest, not 0: alone it may still be MASTER
	}
	return p
}

// lapseHold is how long a node whose VIP lease lapsed ranks lowest, in dead intervals: long enough for a healthy peer to take the role and keep
// it while the starvation lasts, instead of the starved node taking it back each time it gets to run.
const lapseHold = 10

// Dead is the dead interval.
func (m *Machine) Dead() time.Duration { return m.dead }

// VIPLifetime is the kernel lifetime the host gives the VIPs and refreshes on every ActRefreshVIPs. It is one dead interval less one advert
// interval: the peers declare a silent master dead one dead interval after its last advert, and that advert can be one interval younger than the
// last refresh, so a lifetime of a full dead interval would let a killed master's VIPs outlive the takeover (found by the simulator).
func (m *Machine) VIPLifetime() time.Duration { return m.dead - m.cfg.AdvertInterval }

// Start moves INIT to BACKUP (or FAULT with the carrier down) and begins the startup grace.
func (m *Machine) Start(now time.Duration, in Inputs) []Action {
	m.in = in
	m.startAt, m.lastStep = now, now
	m.state = Backup
	if m.mut == mutNoGrace {
		m.grace = 0
	}
	var a []Action
	a = m.evaluate(now, a)
	a = append(a, m.send(now))
	return m.refreshes(now, a)
}

// SetInputs applies a change of the tracked conditions.
func (m *Machine) SetInputs(now time.Duration, in Inputs) []Action {
	a := m.stall(now, nil)
	old := m.Priority()
	m.in = in
	a = m.evaluate(now, a)
	if m.Priority() != old || len(a) > 0 {
		a = append(a, m.send(now))
	}
	m.lastStep = now
	return m.refreshes(now, a)
}

// Shutdown is a clean stop: tell the peers, then give the VIPs up.
func (m *Machine) Shutdown(now time.Duration) []Action {
	var a []Action
	was := m.state
	m.state = Stop
	if m.mut != mutNoStopAdvert {
		a = append(a, m.send(now)) // a fresh Seq, so the peer does not take it for a copy of the last advert
	}
	if was == Master {
		a = append(a, Action{Kind: ActRemoveVIPs, Reason: "stop"})
	}
	a = append(a, Action{Kind: ActNotify, State: Stop})
	m.lastStep = now
	return a
}

// Tick advances time: adverts are sent on schedule, a silent peer is noticed, a stalled master yields.
func (m *Machine) Tick(now time.Duration) []Action {
	if m.state == Stop {
		return nil
	}
	a := m.stall(now, nil)
	st, pr := m.state, m.Priority()
	a = m.evaluate(now, a)
	m.armBurst(st)
	if !m.sent || now-m.lastSend >= m.cfg.AdvertInterval || m.state != st || m.Priority() != pr {
		a = append(a, m.send(now)) // a change of state or priority is told at once, not at the next interval
	} else if m.burst > 0 && now-m.lastSend >= m.cfg.AdvertInterval/takeoverBurstDiv {
		a = append(a, m.send(now))
		m.burst--
	}
	m.lastStep = now
	return m.refreshes(now, a)
}

// refreshes settles the refreshes of one step (the VIP lease of docs/spec/ha-elector.md). When the step also sends an advert, the advert goes first and the refresh after it
// counts from now: a host that runs its actions in order (a starved one: each a whole CPU period) has sent the advert before it extends the
// VIPs, so the peers time out after the VIPs are gone. A refresh whose deadline has passed is dropped, and the VIPs run out.
func (m *Machine) refreshes(now time.Duration, a []Action) []Action {
	var sends, rest []Action
	for _, x := range a {
		switch {
		case x.Kind == ActSend:
			sends = append(sends, x)
		case x.Kind == ActRefreshVIPs:
			if len(sends) > 0 || containsKind(a, ActSend) || m.mut == mutRefreshFromNow {
				x.Until = now + m.VIPLifetime()
			}
			if x.Until > now {
				rest = append(rest, x)
			}
		default:
			rest = append(rest, x)
		}
	}
	if len(sends) == 0 {
		return rest
	}
	// the advert first, unless the step adds the VIPs (a transition into MASTER: add, announce, then advertise as before); the epoch hint
	// stays last, behind the advert
	if containsKind(rest, ActAddVIPs) || containsKind(rest, ActRemoveVIPs) {
		var hint []Action
		if n := len(rest); n > 0 && rest[n-1].Kind == ActPersistEpoch {
			rest, hint = rest[:n-1], []Action{rest[n-1]} // a copy: the append below reuses rest's array
		}
		return append(append(rest, sends...), hint...)
	}
	return append(sends, rest...)
}

func containsKind(a []Action, k Kind) bool {
	for _, x := range a {
		if x.Kind == k {
			return true
		}
	}
	return false
}

// Recv handles an advert that arrived on a path.
func (m *Machine) Recv(now time.Duration, path string, adv Advert) []Action {
	if m.state == Stop || adv.From == m.cfg.ID || !m.isPeer(adv.From) {
		return nil
	}
	a := m.stall(now, nil)
	v := m.peers[adv.From]
	if v == nil {
		v = &peerView{heard: map[string]time.Duration{}}
		m.peers[adv.From] = v
	}
	if m.mut != mutNoSeq && v.boot == adv.Boot && v.seq > 0 {
		if adv.Seq < v.seq { // reordered or replayed: never believed
			m.lastStep = now
			return a
		}
		if adv.Seq == v.seq { // the same advert on another path: that path is alive, nothing else is news
			// ...but only a copy that arrives with the original. A copy of the last advert a dead node sent, replayed later, proves nothing.
			if now-v.seqAt < m.cfg.AdvertInterval {
				v.heard[path] = now
			}
			m.lastStep = now
			return a
		}
	}
	if adv.Epoch > m.epoch && adv.Epoch-m.epoch > maxEpochJump {
		m.lastStep = now
		return a
	}
	v.boot, v.seq, v.seqAt, v.last = adv.Boot, adv.Seq, now, adv
	v.heard[path] = now
	v.stopped = adv.State == Stop
	if adv.Epoch > m.epoch {
		m.epoch = adv.Epoch // not written to the file: the peers carry it (Q-HA-52)
	}
	st, pr := m.state, m.Priority()
	a = m.evaluate(now, a)
	m.armBurst(st)
	if m.state != st || m.Priority() != pr {
		a = append(a, m.send(now))
	}
	m.lastStep = now
	return m.refreshes(now, a)
}

// HeardUnverified records an advert of the pinned peer that failed its MAC on the HA link (Q-HA-54 B, R-ELECT-21): the nodes hold different
// keys. It never changes the election by itself and is not liveness for a MASTER; it only holds back a BACKUP's takeover while it lasts (one
// dead interval) when the advert says MASTER, or BACKUP and outranks this node, so a key mismatch is not a split brain. The host calls it only
// for frames from the peer's pinned address on the HA link, where no third party can send.
func (m *Machine) HeardUnverified(now time.Duration, adv Advert) []Action {
	if m.state == Stop || adv.From == m.cfg.ID || !m.isPeer(adv.From) {
		return nil
	}
	v := m.peers[adv.From]
	if v == nil {
		v = &peerView{heard: map[string]time.Duration{}}
		m.peers[adv.From] = v
	}
	v.unverified, v.unverifiedAt, v.hasUnverified = adv, now, true
	return nil
}

// heldBackUnverified: a peer heard only with a failed MAC on the HA link within one dead interval is MASTER, or a BACKUP that outranks this node.
func (m *Machine) heldBackUnverified(now time.Duration) bool {
	for id, v := range m.peers {
		if !v.hasUnverified || now-v.unverifiedAt >= m.dead {
			continue
		}
		switch u := v.unverified; u.State {
		case Master:
			return true
		case Backup:
			if outranks(u.Priority, id, m.Priority(), m.cfg.ID) {
				return true
			}
		}
	}
	return false
}

// A node that has just taken MASTER sends takeoverBurstCount more adverts, one tenth of an advert interval apart (R-ELECT-27): the old master may be behind a lossy
// path (half the adverts lost, the lab's loss50) and yields only when it hears the new epoch; one advert a second makes that a coin toss per second.
const (
	takeoverBurstCount = 4
	takeoverBurstDiv   = 10
)

func (m *Machine) armBurst(before State) {
	if m.state == Master && before != Master {
		m.burst = takeoverBurstCount
	} else if m.state != Master {
		m.burst = 0
	}
}

func (m *Machine) isPeer(id string) bool {
	for _, p := range m.cfg.Peers {
		if p == id {
			return true
		}
	}
	return false
}

func (m *Machine) advert(now time.Duration) Advert {
	ep := m.epoch
	if m.state == Master {
		ep = m.masterEp // not the highest epoch seen: hearing a higher one must not make a stale master look current
	}
	return Advert{From: m.cfg.ID, State: m.state, Priority: m.Priority(), Epoch: ep, Preempt: m.cfg.Preempt, Boot: m.boot, Seq: m.seq, Hears: m.liveIDs(now)}
}

func (m *Machine) send(now time.Duration) Action {
	m.seq++
	m.lastSend, m.sent = now, true
	ad := m.advert(now)
	return Action{Kind: ActSend, Advert: ad}
}

// stall: a master that was not run for longer than the dead interval (a frozen process, a paused VM) cannot trust its belief: the peers have
// declared it dead and may have taken over. It gives the VIPs up before it does anything else and listens for a new grace. So does a MASTER
// whose VIP lease has lapsed (no advert sent for longer than the VIP lifetime: a starved host): its VIPs are already gone, the peers may be
// timing it out right now, and an advert sent now can arrive after one of them took over, so it must not take them back on its own (a refresh
// counted from that advert gave two holders, simulator, 2026-12-11).
func (m *Machine) stall(now time.Duration, a []Action) []Action {
	if m.mut == mutNoStall || m.state == Init {
		return a
	}
	if m.lapsedTo != 0 && now >= m.lapsedTo {
		m.lapsedTo = 0
	}
	why := "stalled"
	switch {
	case now-m.lastStep > m.dead:
	case m.state == Master && m.sent && now-m.lastSend > m.VIPLifetime() && m.mut != mutRefreshFromNow:
		why = "VIP lease lapsed"
	default:
		return a
	}
	if m.state == Master {
		m.state = Backup
		a = append(a, Action{Kind: ActRemoveVIPs, Reason: why}, Action{Kind: ActNotify, State: Backup, Reason: why})
	}
	m.startAt = now
	if why != "stalled" {
		m.lapsedTo = now + lapseHold*m.dead
	}
	if why != "stalled" && m.grace > m.dead {
		// a lapsed lease: the node ran, only late. One dead interval is enough to hear a peer that took over; a whole grace would leave the
		// pair without a master for it when the peer still defers to this node's rank
		m.startAt = now - m.grace + m.dead
	}
	m.outing = false
	return a
}

func (m *Machine) alive(v *peerView, now time.Duration) bool {
	if v.stopped {
		return false
	}
	if m.mut == mutNeverDead {
		return len(v.heard) > 0
	}
	for _, t := range v.heard {
		if now-t < m.dead {
			return true
		}
	}
	return false
}

// outranks is (priority, then the smaller id) of a over b.
func outranks(ap int, aid string, bp int, bid string) bool {
	if ap != bp {
		return ap > bp
	}
	return aid < bid
}

func (m *Machine) liveIDs(now time.Duration) []string {
	var ids []string
	for id, v := range m.peers {
		if m.alive(v, now) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (m *Machine) evaluate(now time.Duration, a []Action) []Action {
	if m.state == Stop {
		return a
	}
	if m.in.CarrierDown {
		if m.state != Fault {
			if m.state == Master {
				a = append(a, Action{Kind: ActRemoveVIPs, Reason: "carrier"})
			}
			m.state = Fault
			m.outing = false
			a = append(a, Action{Kind: ActNotify, State: Fault, Reason: "carrier"})
		}
		return a
	}
	if m.state == Fault {
		m.state = Backup
		m.startAt = now // a node back from FAULT listens before it acts
		a = append(a, Action{Kind: ActNotify, State: Backup, Reason: "carrier back"})
	}
	ids := m.liveIDs(now)
	for id := range m.contend {
		if m.state != Master || !contains(ids, id) {
			delete(m.contend, id)
		}
	}
	switch m.state {
	case Master:
		for _, id := range ids {
			v := m.peers[id]
			if v.last.State != Master {
				continue
			}
			higher := false
			if m.mut == mutIgnoreEpoch {
				higher = outranks(v.last.Priority, id, m.Priority(), m.cfg.ID)
			} else if v.last.Epoch != m.masterEp {
				higher = v.last.Epoch > m.masterEp
			} else {
				higher = outranks(v.last.Priority, id, m.Priority(), m.cfg.ID)
			}
			if higher && m.mut != mutNoYield {
				m.state = Backup
				a = append(a, Action{Kind: ActRemoveVIPs, Reason: "peer " + id + " outranks"}, Action{Kind: ActNotify, State: Backup, Reason: "yielded"})
				return a
			}
			// A peer MASTER that does not hear us cannot be made to yield by our adverts (a one-way loss): after one dead interval of that, we
			// are the one who can hear, so we give way whatever the rank, and the pair has one MASTER instead of two.
			if !contains(v.last.Hears, m.cfg.ID) {
				since, ok := m.contend[id]
				if !ok {
					m.contend[id] = now
				} else if now-since >= m.dead && m.mut != mutNoYield {
					delete(m.contend, id)
					m.state = Backup
					a = append(a, Action{Kind: ActRemoveVIPs, Reason: "peer " + id + " cannot hear us"}, Action{Kind: ActNotify, State: Backup, Reason: "one-way"})
					return a
				}
			} else {
				delete(m.contend, id)
			}
		}
		if m.in.Maintenance {
			for _, id := range ids {
				v := m.peers[id]
				if v.last.State == Backup && outranks(v.last.Priority, id, m.Priority(), m.cfg.ID) {
					m.state = Backup
					a = append(a, Action{Kind: ActRemoveVIPs, Reason: "maintenance"}, Action{Kind: ActNotify, State: Backup, Reason: "maintenance"})
					return a
				}
			}
		}
		// The VIP lease: the lifetime counts from the last advert this machine sent, which is what the peers time out from; counted from now, a
		// refresh the host applies late (a starved host: each exec a whole CPU period) outlived the takeover by seconds (lab cpu-cap, 2026-12-10).
		// A deadline already past is no refresh: the VIPs run out.
		a = append(a, Action{Kind: ActRefreshVIPs, Until: m.lastSend + m.VIPLifetime()})
	case Backup:
		var masters, backups []string
		for _, id := range ids {
			switch m.peers[id].last.State {
			case Master:
				masters = append(masters, id)
			case Backup:
				backups = append(backups, id)
			}
		}
		if len(masters) > 0 {
			if m.cfg.Preempt && !m.in.LimiterHeld && m.Priority() > 0 {
				all := true
				for _, id := range masters {
					v := m.peers[id]
					if !outranks(m.Priority(), m.cfg.ID, v.last.Priority, id) || !contains(v.last.Hears, m.cfg.ID) {
						all = false // and a master that does not hear us would not see us take over: no preemption it cannot answer
					}
				}
				if all {
					if !m.outing {
						m.outing, m.outSince = true, now
					}
					if now-m.outSince >= m.cfg.PreemptDelay {
						return m.become(now, a, "preempt")
					}
					return a
				}
			}
			m.outing = false
			return a
		}
		m.outing = false
		if now-m.startAt < m.grace || m.in.LimiterHeld || m.Priority() <= 0 {
			return a
		}
		for _, id := range backups {
			if !outranks(m.Priority(), m.cfg.ID, m.peers[id].last.Priority, id) {
				return a
			}
		}
		if m.heldBackUnverified(now) { // Q-HA-54 B: the peer is there, with another key: no second MASTER
			return a
		}
		return m.become(now, a, "no live master")
	}
	return a
}

func (m *Machine) become(now time.Duration, a []Action, why string) []Action {
	m.epoch++
	if m.cfg.Floor != nil && m.mut != mutNoFloor {
		m.epoch = max(m.epoch, m.cfg.Floor())
	}
	m.masterEp = m.epoch
	m.state = Master
	m.outing = false
	// No step waits on the disk (Q-HA-52 B): the epoch file is written last, in the background, as a hint for the next start.
	return append(a,
		Action{Kind: ActAddVIPs, Epoch: m.epoch, Reason: why, Until: now + m.VIPLifetime()}, // the MASTER advert follows in this step
		Action{Kind: ActAnnounce},
		Action{Kind: ActNotify, State: Master, Reason: why},
		Action{Kind: ActPersistEpoch, Epoch: m.epoch, Reason: why})
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
