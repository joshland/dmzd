// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/drift"
)

// The constants of 11.9.
const (
	Listen        = 3.0  // 11.4 step 1: about three advert intervals
	PrimaryWait   = 10.0 // a secondary that finds the peer up but not active waits this long for the primary to become active
	SyncBound     = 60.0 // 11.4 step 3: the sync gate is bounded
	Reeval        = 2.0  // the held states look at the peer again this often
	YieldBound    = 10.0 // a node that gave up the WAN for a takeback waits this long for the peer to become active
	TakebackBound = 30.0 // the primary's takeover after the release must complete within this
	ReplayWindow  = 10   // seconds a signed request stays valid (11.10.1)
	LeasePull     = 10.0 // the standby's lease copy interval
	Tick          = 1.0  // the guard loop
	MaxBody       = 1 << 17
	MinKey        = 32  // bytes of the sync channel's HMAC key
	MinReady      = 5.0 // window mode: ready at least this long before the first move
	maxDelay      = 86400
)

// WitnessWait is the 11.4 wait of phase wait_witness by role.
func WitnessWait(role string) float64 {
	if role == "primary" {
		return 30.0
	}
	return 40.0
}

// The phases of 11.10.3.
const (
	PhaseListen      = "listen"
	PhaseWaitPrimary = "wait_primary"
	PhaseWaitWitness = "wait_witness"
	PhaseLinkDown    = "link_down"
	PhaseSync        = "sync"
	PhaseReady       = "ready"
	PhaseTakeback    = "takeback"
	PhaseYield       = "yield"
	PhaseFenced      = "fenced" // a holder that the lease fenced (contract ha-lease 9.2, 9.3); only with a witness
)

// KeaUnreadable is Obs.Kea when Kea's state cannot be read yet (the spec's None). The zero value of Obs.Kea is "n/a" (no DHCP).
const KeaUnreadable = "(unreadable)"

// Lease is the summary of the lease env file (11.10.1 /state, 11.10.3).
type Lease struct {
	Address string
	Gateway string
	Expires int64
}

func (l *Lease) enc() any {
	if l == nil {
		return nil
	}
	return obj{{"address", l.Address}, {"gateway", l.Gateway}, {"expires", l.Expires}}
}

// PeerState is the peer's GET /state answer (11.10.1).
type PeerState struct {
	Role      string
	VRRP      string // "" is null
	Ready     bool
	Hold      bool
	Reason    string
	Phase     string
	Syncing   string // "" is null
	WanHolder bool
	Lease     *Lease
	Links     *LinkState // the peer's own link state (R-HA-41); nil when it reports none
	Time      int64
	// Raw is the answer as the peer sent it, in its order, with the keys of a newer peer (peerRaw). It is only echoed in the status file;
	// no decision reads it.
	Raw obj
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (p *PeerState) enc() any {
	if p == nil {
		return nil
	}
	if len(p.Raw) > 0 {
		return p.Raw
	}
	return obj{{"role", p.Role}, {"vrrp", nullable(p.VRRP)}, {"ready", p.Ready}, {"hold", p.Hold}, {"reason", p.Reason}, {"phase", p.Phase},
		{"syncing", nullable(p.Syncing)}, {"wan_holder", p.WanHolder}, {"lease", p.Lease.enc()}, {"time", p.Time}}
}

// Obs is one round of observations (11.4). Peer is the peer's /state answer or nil; HAPing: the peer answers ICMP on the HA link; LANPing: the
// peer's own LAN address answers; WitnessPing: the witness answers (nil when none is configured); VRRP: this node's keepalived state from the notify
// script ("" when absent); CTDone / LeaseDone: the sync tasks have finished; Kea: "" or "n/a" (no DHCP), Kea's HA state, or KeaUnreadable.
type Obs struct {
	Peer        *PeerState
	HAPing      bool
	LANPing     bool
	WitnessPing *bool
	VRRP        string
	CTDone      bool
	LeaseDone   bool
	Kea         string
	// PeerBye is true for up to 120 s after the peer's guard announced its stop (POST /bye) while it has not answered since; only the lease hook reads it.
	PeerBye bool
	// Maint is true while this node is in maintenance (dmzctl ha maintenance on / failover: /run/dmz/ha.maint): it is demoted on purpose and must not ask for the lease; only the lease hook reads it.
	Maint bool
	// WANPresent is true while the shared WAN device exists on this node; only the lease hook reads it (the knell is sent after the device is gone, contract 9.5).
	WANPresent bool
	// Links is this node's link state (debounced) in a shared-WAN pair (R-HA-41); nil without link fitness: the machine then behaves as before.
	Links *LinkState
	// Lease is the lease hook's answer for this tick (contract 9.2); nil without a witness.
	Lease *LeaseView
	LL    []LLState // link-local paths (Q-HA-9, R-SW-36); nil unless ha.link.mode is linklocal
	// Overlay and WAN are the overlay's inner peer address and the WAN gateway answering (R-HA-25 classes overlay and wan); nil when not observed. They are
	// evidence about those paths only: no decision about the peer's life reads them (an overlay that is silent means unreachable, never dead, R-HA-33).
	Overlay *bool
	WAN     *bool
	// Applying is true while an apply or a rollback holds the apply lock on this node (R-APPLY-54, Q-HA-46): its own, announced link interruptions
	// (a restart of dhcpcd-wan, a networkd reload) give the role away only if a link is still down a hold-up after the lock is released.
	Applying bool
}

// haUp is the v4 HA link: keepalived's VRRP adverts travel on it, so a node may be released (go active when the peer is gone) only while it works.
// A live LL path with a dead v4 link is a live peer beside a broken VRRP transport: the node is held (link_down), never active beside it (R-SW-9, Q-HA-9).
func (o Obs) haUp() bool { return o.Peer != nil || o.HAPing }

// llUp is true when any link-local path hears the peer (Q-HA-9, R-SW-36): a live LL path is a live peer.
func (o Obs) llUp() bool {
	for _, p := range o.LL {
		if p.Up {
			return true
		}
	}
	return false
}

// LLState is one link-local heartbeat path as the guard reports it (Q-HA-9, R-SW-36). LastSeen is epoch seconds, 0 when never.
type LLState struct {
	Iface    string
	Up       bool
	LastSeen float64
	PeerLL   string
	Drops    int
	Reason   string
	Pin      string     // Q-HA-10: the peer's key against the pin (pairing.PinState); "" when the path does not say
	Drift    drift.View // R-HA-34: the peer clock's offset read from this path's frames; Fresh false when none was read
	Bye      *LLBye     // R-HA-42: the peer's death knell on this path, nil when none
}

// LLBye is a peer's knell as the link-local path read it.
type LLBye struct {
	Role, Why string
	At        float64
}

func (l LLState) enc() obj {
	var seen *float64
	if l.LastSeen != 0 {
		seen = &l.LastSeen
	}
	o := obj{{"interface", l.Iface}, {"up", l.Up}, {"last_seen", seen}, {"peer_ll", nullable(l.PeerLL)}, {"drops", l.Drops}, {"reason", l.Reason}}
	if l.Pin != "" {
		o = append(o, kv{"pin", l.Pin})
	}
	if l.Drift.Fresh { // R-HA-34: after pin; absent until a frame was read, so a status without it stays byte for byte
		o = append(o, kv{"clock_offset", round3(l.Drift.Offset)}, kv{"clock_raised", l.Drift.Raised})
	}
	return o
}

func (o Obs) peerActive() bool { return o.Peer != nil && o.Peer.VRRP == "MASTER" }

func (o Obs) witnessUp() bool { return o.WitnessPing != nil && *o.WitnessPing }

// GuardHeard says whether the peer's guard is heard, for the lease (contract ha-lease 9.2, R-HA-43): its state over the sync channel or a link-local heartbeat, both of which only a running
// guard sends. A peer that answers a ping but whose guard is killed or hung is not heard: its dead-man check (R-HA-43) takes it out of MASTER and the standby may then take the lease. A pair
// with no link-local path (no heartbeat of the guard other than the state) uses Class, as before.
func (o Obs) GuardHeard() bool {
	if len(o.LL) == 0 {
		return o.Class() != "dead"
	}
	return o.Peer != nil || o.llUp()
}

// Class is the best evidence about the peer: active | up | link_down | dead (11.4).
func (o Obs) Class() string {
	switch {
	case o.peerActive():
		return "active"
	case o.haUp():
		return "up"
	case o.LANPing || o.llUp():
		return "link_down"
	}
	return "dead"
}

var rank = map[string]int{"dead": 0, "link_down": 1, "up": 2, "active": 3}

// Settings are what a config reload may change (R-SW-22).
type Settings struct {
	Role    string
	Witness bool   // a witness is configured
	Mode    string // delay | manual | window
	Delay   int
	Window  string // "" when none
	Max     int
	Period  int
}

// Machine is the guard's decision table. Step(now, obs) returns nothing; read Hold, Reason, Phase and Want afterwards.
type Machine struct {
	Settings
	Local func(now float64) time.Time // the local time for window mode

	T0     float64
	Phase  string
	TPhase float64
	Hold   bool
	Reason string
	Best   string
	// LeaseHeld is the reason a standby is held back by the lease overlay (a witness pair: no grant, failover blocked); "" without a witness. LeaseForced is the admin's
	// force-up (dmzctl ha takeover --force, contract 9.6): while set the overlay and the fence do nothing.
	LeaseHeld   string
	LeaseForced bool
	// LinkAlarm says why a link failure cannot be answered by a failover (R-HA-41); LinkFailAt is when this node gave the role up for a link.
	LinkAlarm   string
	LinkFailAt  float64
	HasLinkFail bool
	// ApplyQuietUntil is when the last apply lock seen on this node stops shielding a link failure from the yield (the lock's release plus LinkUpAfter and LinkDownAfter, Q-HA-46).
	ApplyQuietUntil float64
	Syncing         string  // "" is none
	ReadySince      float64 // valid when HasReady
	HasReady        bool
	Want            []string // actions for the driver: sync_start, takeback
	Events          []string // log lines for the driver
	Obs             Obs
	PrevVRRP        string
	TBTimes         []float64 // automatic takebacks in the period
	TBBlocked       string    // why automatic takeback stopped (latched until reset); "" is none
	TBFailed        int       // failed takebacks in a row: each doubles the next delay
	TBMasterAt      float64   // the primary became active by takeback at this time (valid when HasTBMaster)
	HasTBMaster     bool
	WindowDone      int // the window instance a takeback was tried in (valid when HasWindowDone)
	HasWindowDone   bool
	ManualReq       bool
	Stopping        bool // the guard is being stopped: nothing that happens now is a failed takeback (R-SW-21)
	// FailSafe is set by the guard when no path is trusted and at least one is suppressed or still in its hold-up (R-HA-25 rule 7): the
	// machine keeps its phase and role for the tick and decides nothing, in particular it does not promote.
	FailSafe bool
	// NoInitiate is set by the guard while the role-change limiter is tripped (R-HA-30): no automatic takeback starts. The operator's
	// takeback and the release of a node whose peer is dead (R-SW-8: nobody stays dark) are not initiations and still happen.
	NoInitiate bool
}

// NewMachine starts held (R-SW-5), listening for the peer; with resume it starts as the holder (guard restart on the active node, R-SW-14).
func NewMachine(now float64, s Settings, local func(float64) time.Time, resume bool) *Machine {
	if local == nil {
		local = func(t float64) time.Time { return time.Unix(int64(t), 0) }
	}
	m := &Machine{Settings: s, Local: local, T0: now, Phase: PhaseListen, TPhase: now, Hold: true, Reason: "starting: listening for the peer", Best: "dead"}
	if resume {
		m.Phase, m.Hold, m.Reason = PhaseReady, false, "resumed as the holder (guard restart on the active node)"
		m.log(m.Reason)
	}
	return m
}

func (m *Machine) log(msg string) { m.Events = append(m.Events, msg) }

func (m *Machine) goTo(now float64, phase string, hold bool, reason string) {
	if phase != m.Phase {
		m.TPhase = now
	}
	m.Phase, m.Hold = phase, hold
	if reason != m.Reason {
		m.log(phase + ": " + reason)
	}
	m.Reason = reason
}

func (m *Machine) release(now float64, reason string) {
	m.goTo(now, PhaseReady, false, reason)
	m.Syncing = ""
}

// EffectiveDelay is min(delay * 2^failed, 86400) (11.5).
func (m *Machine) EffectiveDelay() int {
	d := m.Delay
	for i := 0; i < m.TBFailed && d > 0 && d < maxDelay; i++ {
		d *= 2
	}
	return min(d, maxDelay)
}

// decide is the decision table of 11.4 for the best evidence cls.
func (m *Machine) decide(now float64, o Obs, cls string) {
	switch cls {
	case "active":
		m.Want = append(m.Want, "sync_start")
		m.goTo(now, PhaseSync, true, "syncing")
	case "up":
		if m.Role == "primary" {
			m.release(now, "the peer is up and not active: the primary releases at once")
		} else {
			m.goTo(now, PhaseWaitPrimary, true, "waiting for the primary to become active")
		}
	case "link_down":
		m.goTo(now, PhaseLinkDown, true, "ha link down, peer alive on lan")
	default:
		if !m.Witness || o.witnessUp() {
			m.release(now, "the peer is silent on both paths: cold start or a dead peer")
		} else {
			m.goTo(now, PhaseWaitWitness, true,
				fmt.Sprintf("the peer and the witness are silent: waiting %d s before going active alone", int(WitnessWait(m.Role))))
		}
	}
}

// Step is the tick.
func (m *Machine) Step(now float64, o Obs) {
	if m.LeaseHeld != "" && o.Lease != nil && o.VRRP == "FAULT" {
		// the lease overlay's own hold puts a standby's keepalived in FAULT (the hold file it tracks); to the machine it is still the standby it was: ready for a takeback or a handover
		o.VRRP = "BACKUP"
	}
	m.Obs = o
	m.Want = nil
	if m.FailSafe {
		return
	}
	switch m.Phase {
	case PhaseListen:
		if rank[o.Class()] > rank[m.Best] {
			m.Best = o.Class()
		}
		if now-m.T0 >= Listen {
			m.decide(now, o, m.Best)
		}
	case PhaseLinkDown:
		if now-m.TPhase >= Reeval {
			if o.Class() != "link_down" {
				m.decide(now, o, o.Class())
			} else {
				m.TPhase = now
			}
		}
	case PhaseWaitPrimary:
		switch {
		case o.peerActive():
			m.decide(now, o, "active")
		case !o.haUp():
			m.decide(now, o, o.Class())
		case now-m.TPhase >= PrimaryWait:
			m.release(now, "the primary did not become active within 10 s")
		}
	case PhaseWaitWitness:
		cls := o.Class()
		switch {
		case cls != "dead":
			m.decide(now, o, cls)
		case o.witnessUp():
			m.release(now, "the witness answers: the peer is dead")
		case now-m.TPhase >= WitnessWait(m.Role):
			m.release(now, "the witness stayed silent: a lone survivor does not stay dark")
		}
	case PhaseSync:
		m.sync(now, o)
	case PhaseYield:
		switch {
		case o.peerActive():
			m.release(now, "the peer is active")
		case o.Class() == "dead": // R-SW-8 in spirit: the node that was to take over is gone, nobody may stay dark
			m.release(now, "the peer is silent on both paths: clearing the hold, this node is active again")
		case now-m.TPhase >= YieldBound:
			m.release(now, "the peer did not become active within 10 s: clearing the hold")
		}
	case PhaseTakeback:
		if o.VRRP == "MASTER" {
			m.TBMasterAt, m.HasTBMaster = now, true
			m.goTo(now, PhaseReady, false, "took the WAN back")
		} else if now-m.TPhase >= TakebackBound {
			m.TBFailed++
			m.log(fmt.Sprintf("takeback failed: not active %d s after the release; next delay %d s", int(TakebackBound), m.EffectiveDelay()))
			m.goTo(now, PhaseReady, false, "takeback failed")
		}
	}
	m.applyLinks(now, o) // a shared-WAN pair with link fitness only (Obs.Links non-nil)
	m.applyLease(now, o) // a witness pair only (Obs.Lease non-nil): the fence and the standby's hold; without a witness it does nothing
	if m.Phase == PhaseReady {
		m.runtime(now, o)
	}
	m.updateReadySince(now, o)
	m.PrevVRRP = o.VRRP
}

func (m *Machine) sync(now float64, o Obs) {
	switch o.Class() {
	case "dead": // R-SW-8: a dead peer overrides the gate
		m.release(now, "the peer died during the sync: active without a complete sync beats no internet (R-SW-8)")
		return
	case "link_down":
		m.goTo(now, PhaseLinkDown, true, "ha link down, peer alive on lan")
		return
	case "up":
		m.release(now, "the peer is no longer active: nothing to sync")
		return
	}
	var pend []string
	if !o.CTDone {
		pend = append(pend, "conntrack")
	}
	if !o.LeaseDone {
		pend = append(pend, "lease")
	}
	if o.Kea == KeaUnreadable || o.Kea == "waiting" || o.Kea == "syncing" {
		pend = append(pend, "kea")
	}
	m.Syncing = strings.Join(pend, ", ")
	switch {
	case len(pend) == 0:
		m.release(now, "sync complete")
	case now-m.TPhase >= SyncBound:
		m.release(now, "sync bound (60 s) reached, still waiting for "+strings.Join(pend, ", "))
	}
}

// runtime is R-SW-9 and the takeback rules (11.5), for a node that is released and synced.
func (m *Machine) runtime(now float64, o Obs) {
	if o.VRRP != "MASTER" && !o.haUp() && (o.LANPing || o.llUp()) {
		m.goTo(now, PhaseLinkDown, true, "ha link down, peer alive on lan")
		return
	}
	if m.HasTBMaster { // did the takeback hold for the delay it took to earn?
		// only a state change keepalived reports while the guard keeps running is a lost WAN; STOP or a stopping guard is not (R-SW-21)
		if (o.VRRP == "BACKUP" || o.VRRP == "FAULT") && m.PrevVRRP == "MASTER" && !m.Stopping {
			m.TBFailed++
			m.HasTBMaster = false
			m.log(fmt.Sprintf("takeback failed: the WAN was lost again; next delay %d s", m.EffectiveDelay()))
		} else if now-m.TBMasterAt >= float64(m.EffectiveDelay()) {
			m.TBFailed = 0
			m.HasTBMaster = false
		}
	}
	if blocked, _ := m.linksBlockTakeback(now, o); blocked && m.Role == "primary" && o.VRRP == "BACKUP" {
		m.ManualReq = false // a node with a link down, or one that has just given the role up for a link, does not take it back (R-HA-41)
		return
	}
	if m.Role != "primary" || o.VRRP != "BACKUP" || !o.peerActive() || !m.HasReady {
		if m.ManualReq && o.VRRP == "MASTER" {
			m.ManualReq = false
		}
		return
	}
	if m.ManualReq {
		m.ManualReq = false
		m.takeback(now, false)
		return
	}
	if m.TBBlocked != "" || m.Mode == "manual" || m.NoInitiate {
		return
	}
	switch m.Mode {
	case "delay":
		if now-m.ReadySince >= float64(m.EffectiveDelay()) {
			m.takeback(now, true)
		}
	case "window":
		inside, key := InWindow(m.Window, m.Local(now))
		if inside && !(m.HasWindowDone && key == m.WindowDone) && now-m.ReadySince >= MinReady {
			m.WindowDone, m.HasWindowDone = key, true
			m.takeback(now, true)
		}
	}
}

// R-SW-10: the automatic takeback, its delay and limit
func (m *Machine) takeback(now float64, counted bool) {
	if counted {
		m.TBTimes = m.pruned(now)
		if len(m.TBTimes) >= m.Max {
			m.TBBlocked = fmt.Sprintf("automatic takeback stopped: %d takebacks within %d s "+
				"(`dmzctl ha takeback` still works, `dmzctl ha takeback --reset` clears this)", m.Max, m.Period)
			m.log(m.TBBlocked)
			return
		}
		m.TBTimes = append(m.TBTimes, now)
	}
	m.Want = append(m.Want, "takeback")
	m.goTo(now, PhaseTakeback, false, "taking the WAN back: asking the peer to release it")
}

func (m *Machine) pruned(now float64) []float64 {
	var out []float64
	for _, t := range m.TBTimes {
		if now-t < float64(m.Period) {
			out = append(out, t)
		}
	}
	return out
}

func (m *Machine) updateReadySince(now float64, o Obs) {
	ok := (m.Phase == PhaseReady || m.Phase == PhaseTakeback) && !m.Hold && (o.VRRP == "BACKUP" || o.VRRP == "MASTER")
	switch {
	case !ok:
		m.HasReady = false
	case !m.HasReady || (m.PrevVRRP == "MASTER" && o.VRRP != "MASTER"):
		m.ReadySince, m.HasReady = now, true // a node that loses the WAN starts its readiness again
	}
}

// Ready is the "ready" of 11.4: phase ready or takeback, hold 0, vrrp BACKUP or MASTER.
func (m *Machine) Ready() bool { return m.HasReady }

// OnReleaseRequest: the peer (the primary) asks this node to give up the WAN for a takeback (POST /release, 11.5). Returns (ok, why).
func (m *Machine) OnReleaseRequest(now float64) (bool, string) {
	if m.Obs.VRRP != "MASTER" {
		return false, "not active"
	}
	m.goTo(now, PhaseYield, true, "released to the peer (takeback)")
	return true, "released"
}

// TakebackCmd is `dmzctl ha takeback`: make the primary active (11.5). Returns (ok, message).
func (m *Machine) TakebackCmd(now float64) (bool, string) {
	o := m.Obs
	if blocked, why := m.linksBlockTakeback(now, o); blocked && o.VRRP != "MASTER" {
		return false, "refused: " + why
	}
	if m.Phase != PhaseReady && m.Phase != PhaseTakeback {
		return false, "not ready: " + m.Reason
	}
	if m.Role == "primary" {
		if o.VRRP == "MASTER" {
			return true, "this node already holds the WAN"
		}
		if !o.peerActive() {
			return false, "the peer does not hold the WAN: nothing to take back"
		}
		m.ManualReq = true
		return true, "takeback requested: the peer is asked to release the WAN"
	}
	if o.VRRP != "MASTER" {
		return true, "the primary already holds the WAN"
	}
	if o.Peer == nil || !o.Peer.Ready {
		return false, "the primary is not ready (it must be a synced standby first)"
	}
	m.goTo(now, PhaseYield, true, "released to the primary (takeback)")
	return true, "this node released the WAN: the primary takes it over"
}

// ForceCmd is the admin's forced takeover (11.14: `dmzctl ha takeover --force`, Q-LEASE-6 rule 4): it releases a held node without a witness grant, so keepalived may make it
// active. It is refused while the peer is heard on any path (class other than dead: use a planned handover, takeback on the peer or `ha failover` there). No promise has been
// given by this node until the standby's own lease grant exists (not built), so there is none to wait out; when it does, this is where the wait of L+G goes. who is for the log.
// R-SW-33: the admin override, takeover --force
func (m *Machine) ForceCmd(now float64, who string) (bool, string) {
	if c := m.Obs.Class(); c != "dead" {
		return false, "refused: the peer is heard (" + c + "): use a planned handover (`dmzctl ha failover` on the active node, or `dmzctl ha takeback`)"
	}
	if m.LeaseHeld != "" || m.Phase == PhaseFenced { // the lease holds it back: the admin's last word (contract 9.6)
		m.LeaseForced, m.LeaseHeld = true, ""
		m.log("forced takeover by " + who + ": the lease overlay and the fence are off for this node")
		if m.Phase == PhaseFenced {
			m.release(now, "forced takeover by "+who)
		}
		return true, "forced: this node ignores the lease and may become active; make sure the other node is down or cut off from the WAN"
	}
	if !m.Hold {
		return true, "this node is not held: nothing to release"
	}
	m.log("forced takeover by " + who + ": the peer is silent on every path; released without a witness grant")
	m.release(now, "forced takeover by "+who)
	return true, "forced: this node is released and may become active; make sure the other node is down or cut off from the WAN"
}

func pyNone(s string) string {
	if s == "" {
		return "None"
	}
	return s
}

// Reconfigure is a config reload (SIGHUP, R-SW-22): the settings change, the state stays. Returns what changed, as the log line lists it.
func (m *Machine) Reconfigure(n Settings) []string {
	old := m.Settings
	m.Settings = n
	if n.Mode != "window" || n.Window != old.Window {
		m.HasWindowDone = false // a new window is a new chance
	}
	var out []string
	add := func(k, a, b string) {
		if a != b {
			out = append(out, k+" "+a+" -> "+b)
		}
	}
	pyBool := func(b bool) string {
		if b {
			return "True"
		}
		return "False"
	}
	add("role", old.Role, n.Role)
	add("witness", pyBool(old.Witness), pyBool(n.Witness))
	add("mode", old.Mode, n.Mode)
	add("delay", strconv.Itoa(old.Delay), strconv.Itoa(n.Delay))
	add("window", pyNone(old.Window), pyNone(n.Window))
	add("max", strconv.Itoa(old.Max), strconv.Itoa(n.Max))
	add("period", strconv.Itoa(old.Period), strconv.Itoa(n.Period))
	return out
}

// Reset is `dmzctl ha takeback --reset`.
func (m *Machine) Reset() {
	m.TBTimes, m.TBBlocked, m.TBFailed, m.HasWindowDone = nil, "", 0, false
	m.log("takeback counter reset")
}

// Status is the status object of 11.10.3 without the daemon fields.
type Status struct {
	Role, Phase   string
	Hold          bool
	Reason        string
	Syncing       string
	Ready         bool
	ReadySince    float64
	HasReady      bool
	Mode          string
	Delay         int
	DelayBase     int
	Window        string
	Takebacks     int
	Max, Period   int
	Blocked       string
	Failed        int
	ManualPending bool
}

// Status reports the machine; like the formula it drops the takebacks older than the period.
func (m *Machine) Status(now float64) Status {
	m.TBTimes = m.pruned(now)
	return Status{Role: m.Role, Phase: m.Phase, Hold: m.HoldNow(), Reason: m.ReasonNow(), Syncing: m.Syncing, Ready: m.Ready(), ReadySince: m.ReadySince,
		HasReady: m.HasReady, Mode: m.Mode, Delay: m.EffectiveDelay(), DelayBase: m.Delay, Window: m.Window, Takebacks: len(m.TBTimes), Max: m.Max,
		Period: m.Period, Blocked: m.TBBlocked, Failed: m.TBFailed, ManualPending: m.ManualReq}
}

func (s Status) pairs() obj {
	var rs any
	if s.HasReady {
		rs = s.ReadySince
	}
	return obj{{"role", s.Role}, {"phase", s.Phase}, {"hold", s.Hold}, {"reason", s.Reason}, {"syncing", nullable(s.Syncing)}, {"ready", s.Ready},
		{"ready_since", rs}, {"mode", s.Mode}, {"delay", s.Delay}, {"delay_base", s.DelayBase}, {"window", nullable(s.Window)},
		{"takebacks", s.Takebacks}, {"max", s.Max}, {"period", s.Period}, {"blocked", nullable(s.Blocked)}, {"failed", s.Failed},
		{"manual_pending", s.ManualPending}}
}

// JSON is the status object as the formula's json.dumps writes it (11.10.2 status answer).
func (s Status) JSON() string { return pyEncode(s.pairs()) }

// ParseWindow reads "03:00-04:00" as (start minute, end minute) of the local day.
func ParseWindow(w string) (int, int, error) {
	a, b, ok := strings.Cut(w, "-")
	if !ok || len(a) != 5 || len(b) != 5 {
		return 0, 0, fmt.Errorf("window %q is not HH:MM-HH:MM", w)
	}
	f := func(s string) (int, error) {
		h, e1 := strconv.Atoi(s[:2])
		m, e2 := strconv.Atoi(s[3:5])
		if e1 != nil || e2 != nil || s[2] != ':' {
			return 0, fmt.Errorf("window %q is not HH:MM-HH:MM", w)
		}
		return h*60 + m, nil
	}
	s, err := f(a)
	if err != nil {
		return 0, 0, err
	}
	e, err := f(b)
	return s, e, err
}

// pyOrdinal is date.toordinal(): 0001-01-01 is 1.
func pyOrdinal(t time.Time) int {
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return int(d.Unix()/86400) + 719163
}

// InWindow reports whether the local time lt is inside the window (start inclusive, end exclusive, may wrap midnight), and the ordinal day the
// window instance started on (a window that wraps past midnight started yesterday after 00:00), 11.5. A window that does not parse is never inside.
func InWindow(window string, lt time.Time) (bool, int) {
	s, e, err := ParseWindow(window)
	today := pyOrdinal(lt)
	if err != nil {
		return false, today
	}
	minute := lt.Hour()*60 + lt.Minute()
	switch {
	case s < e:
		return s <= minute && minute < e, today
	case minute >= s:
		return true, today
	case minute < e:
		return true, today - 1
	}
	return false, today
}
