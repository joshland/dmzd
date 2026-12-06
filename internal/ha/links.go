// SPDX-License-Identifier: GPL-2.0-only

package ha

import "strings"

// Link fitness (R-HA-41, contract ha-lease 9.14): the guard of a shared-WAN pair counts three links of a node, WAN, LAN and HA. With exactly one of WAN or LAN down on the active node and the peer
// fit (all its links up and ready), the active node gives up the role; with two or more links down, or the peer not fit or unknown, nothing moves and an alarm says so; a loss of the HA link,
// which both nodes share, never moves the role.

// LinkState is the stable (debounced) state of a node's three links.
type LinkState struct {
	WAN, LAN, HA bool
}

// Down lists the links that are down, in the order wan, lan, ha.
func (l LinkState) Down() []string {
	var d []string
	if !l.WAN {
		d = append(d, "wan")
	}
	if !l.LAN {
		d = append(d, "lan")
	}
	if !l.HA {
		d = append(d, "ha")
	}
	return d
}

// All reports whether every link is up.
func (l LinkState) All() bool { return l.WAN && l.LAN && l.HA }

// The debounce of a link (the damping of R-HA-25 in its simplest form): a link counts as down only after it has been down for LinkDownAfter seconds without a break, and as up again only after
// LinkUpAfter seconds up (its hold-up), so a link that flaps faster is held at its last state and counts once. After a link failover the node that gave up the role does not take it back for
// NoTakebackAfterLinkFail seconds, and not while a link of its own is down.
const (
	LinkDownAfter           = 3.0
	LinkUpAfter             = 10.0
	NoTakebackAfterLinkFail = 120.0
)

type linkDebounce struct {
	up    bool
	init  bool
	since float64 // when the raw reading last differed from the stable state
	diff  bool
}

// feed takes one raw reading at now and returns the stable state. A link starts up: nothing is judged before it has been seen down.
func (d *linkDebounce) feed(now float64, raw bool) bool {
	if !d.init {
		d.up, d.init = true, true
	}
	if raw == d.up {
		d.diff = false
		return d.up
	}
	if !d.diff {
		d.diff, d.since = true, now
	}
	after := LinkDownAfter
	if raw {
		after = LinkUpAfter
	}
	if now-d.since >= after {
		d.up, d.diff = raw, false
	}
	return d.up
}

// peerFit says whether the peer can take the WAN: its links are all up and it is ready, as it reported them in its last state; unknown is not fit.
func (o Obs) peerFit() (bool, string) {
	switch {
	case o.Peer == nil:
		return false, "its state is unknown"
	case o.Peer.Links == nil:
		return false, "it reports no link state"
	case !o.Peer.Links.All():
		return false, "its " + strings.Join(o.Peer.Links.Down(), " and ") + " link is down"
	case !o.Peer.Ready:
		return false, "it is not ready"
	}
	return true, ""
}

// applyLinks is the machine's part of link fitness (contract 9.14): only the holder acts. It sets LinkAlarm for the case no failover can help and gives up the role (phase yield: hold true,
// keepalived goes BACKUP and the peer takes over) when exactly one of WAN or LAN is down and the peer is fit.
func (m *Machine) applyLinks(now float64, o Obs) {
	m.LinkAlarm = ""
	if o.Applying { // Q-HA-46: the shield lasts the apply and one hold-up after it
		m.ApplyQuietUntil = now + LinkUpAfter + LinkDownAfter // the hold-up, and a tick or two of slack for the last tick that saw the lock
	}
	l := o.Links
	if l == nil || o.VRRP != "MASTER" || m.Phase != PhaseReady || m.Hold {
		return
	}
	down := l.Down()
	switch {
	case len(down) == 0:
		return
	case len(down) >= 2:
		m.LinkAlarm = "two or more links are down (" + strings.Join(down, ", ") + "): no failover can help, the role stays here"
		return
	case down[0] == "ha": // the HA link is down on both nodes: the peer is not fit, nothing moves (AL-HA-2 says so)
		return
	}
	if o.Applying || now < m.ApplyQuietUntil {
		// Q-HA-46 A (owner 2026-12-06): an apply on this node interrupts its links on purpose (a changed pin restarts dhcpcd-wan, R-SW-46) and says so
		// first; the role stays while it runs and for the link's hold-up after it. A link still down after that is a real failure and yields below.
		return
	}
	if fit, why := o.peerFit(); !fit {
		m.LinkAlarm = "the " + down[0] + " link is down and the peer is not fit (" + why + "): the role stays here"
		return
	}
	m.LinkFailAt, m.HasLinkFail = now, true
	m.goTo(now, PhaseYield, true, "link failover: the "+down[0]+" link is down and the peer is fit")
	m.Syncing = ""
}

// linksBlockTakeback reports whether this node must not take the role back now: a link of its own is down, or it gave the role up for a link less than NoTakebackAfterLinkFail ago.
func (m *Machine) linksBlockTakeback(now float64, o Obs) (bool, string) {
	if o.Links == nil {
		return false, ""
	}
	if d := o.Links.Down(); len(d) > 0 {
		return true, "its " + strings.Join(d, " and ") + " link is down"
	}
	if m.HasLinkFail && now-m.LinkFailAt < NoTakebackAfterLinkFail {
		return true, "it gave the role up for a link failure less than 120 s ago"
	}
	return false, ""
}

func linksObj(l LinkState) obj { return obj{{"wan", l.WAN}, {"lan", l.LAN}, {"ha", l.HA}} }
