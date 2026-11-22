// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// SecretRows is the R-CLI-52 F1 secret check (field incident 2026-11-21: a takeover that failed at the apply for want of ha/sync.key). A secret file the
// config names and the apply reads and fails on when it is absent is a FIX: the HA password (ha.auth_pass_file, the keepalived file needs it) and the sync
// key (ha.sync_key_file, R-APPLY-10, R-SEC-41), both only when an HA pair is configured. Every other named secret file (the HE update password, the peer
// token, an OSPF key) may be supplied later (R-WEB-37) and is a warn.
func SecretRows(c *cli.Ctx, m *model.Model, doc *config.Map) []Row {
	var rows []Row
	for _, ref := range secretfiles.Needed(doc) {
		st := secretfiles.Inspect(c.RP(ref.Path))
		if st.OK() {
			continue
		}
		what := "secret " + ref.Path
		how := secretHow(ref)
		required := m != nil && m.Ha != nil && (ref.Pattern == secretfiles.KeyHAAuth || ref.Pattern == secretfiles.KeyHASync)
		if required {
			rows = append(rows, Row{"FIX", what, fmt.Sprintf("%s (%s) is %s and the apply needs it (%s): the takeover would fail after NetworkManager is off. %s", ref.Key, ref.Path, secretState(st.Status), ref.Purpose, how)})
		} else {
			rows = append(rows, Row{"warn", what, fmt.Sprintf("%s (%s) is %s: supply it before the feature that uses it is needed. %s", ref.Key, ref.Path, secretState(st.Status), how)})
		}
	}
	return rows
}

func secretState(status string) string {
	switch status {
	case secretfiles.StatusMissing:
		return "missing"
	case secretfiles.StatusBadMode:
		return "readable by group or others (chmod 600)"
	case secretfiles.StatusEmpty:
		return "empty"
	case secretfiles.StatusSymlink:
		return "a symbolic link (refused)"
	}
	return status
}

func secretHow(ref secretfiles.Ref) string {
	switch ref.Pattern {
	case secretfiles.KeyHAAuth, secretfiles.KeyHASync:
		return "`dmzctl bootstrap` creates the HA secrets on the first node; on the second node copy the same files from the first (dmzctl secret generate " + ref.Path + " makes a new one)"
	}
	return "dmzctl secret generate " + ref.Path + " (random) or dmzctl secret set " + ref.Path + " (typed)"
}

// LockOutRows is the R-CLI-52 F1 lock-out check: the interface that carries the admin's ssh session (SSH_CONNECTION, the local address) against what the
// new configuration does to it. A console run has no SSH_CONNECTION and gets no row. FIX: the interface becomes the WAN and wan_to_local has no ssh, or
// no zone and no link of the configuration mentions it. warn: the WAN carries ssh but the hold ruleset (firewall.hold_ssh) cuts it while it is in force,
// or the interface's address changes.
func LockOutRows(c *cli.Ctx, m *model.Model) []Row {
	if m == nil || len(strings.Fields(c.Env("SSH_CONNECTION"))) != 4 {
		return nil
	}
	n, err := discover(c)
	if err != nil || n.Mgmt == "" {
		return nil
	}
	var nic *NIC
	for i := range n.NICs {
		if n.NICs[i].Name == n.Mgmt {
			nic = &n.NICs[i]
		}
	}
	if nic == nil {
		return nil
	}
	local := strings.Fields(c.Env("SSH_CONNECTION"))[2]
	const console = "Run the takeover from the console (it has no ssh session to lose), or "
	row := func(level, detail string) []Row { return []Row{{level, "lock-out", detail}} }
	hasSSH := func(l []string) bool {
		for _, s := range l {
			if s == "ssh" {
				return true
			}
		}
		return false
	}
	switch {
	case linkIs(m, m.Wan.Link, *nic):
		if !hasSSH(m.Firewall.WanToLocal) {
			return row("FIX", "your ssh session arrives on "+nic.Name+" ("+local+"), which the configuration makes the WAN, and firewall.wan_to_local has no ssh: the new firewall would drop this session and you could not reconnect. "+
				console+"add ssh to firewall.wan_to_local (this opens ssh on the WAN, rate-limited, R-FW-5)")
		}
		if m.Firewall.HoldSSH != "all" {
			return row("FIX", "your ssh session arrives on the WAN interface "+nic.Name+" ("+local+"): while the hold ruleset is in force (firewall.hold_ssh is \""+m.Firewall.HoldSSH+"\", it admits ssh only on the other interfaces) the apply would cut it, and the hold stays if the real ruleset then fails to load. "+
				console+"set firewall.hold_ssh: all (ssh from the WAN during the hold, rate-limited; the values are all, lan, none)")
		}
		return addrRow(m.Wan.Link, nic, local)
	}
	if m.Firewall.HoldSSH == "none" { // the hold admits no ssh at all, on no interface
		return row("FIX", "your ssh session arrives on "+nic.Name+" ("+local+"), and firewall.hold_ssh is \"none\": the hold ruleset admits no ssh and the apply would cut it. "+console+"set firewall.hold_ssh: lan (or all)")
	}
	for _, l := range m.Lans {
		if linkIs(m, l.Link, *nic) {
			return addrRow(l.Link, nic, local)
		}
	}
	if m.Ha != nil && linkIs(m, m.Ha.Link, *nic) {
		return nil
	}
	if mentioned(m, *nic) {
		return nil
	}
	return row("FIX", "your ssh session arrives on "+nic.Name+" ("+local+"), an interface no zone and no link of the configuration names: the takeover would leave it without an address or ruleset. "+
		console+"give it a zone (lan: or a zones entry) in the configuration")
}

// addrRow is the warn for a session address the new configuration does not keep on the interface (the third lock-out case).
func addrRow(l model.Link, nic *NIC, local string) []Row {
	ip, err := netip.ParseAddr(local)
	if err != nil || l.Addr == nil {
		return nil // a DHCP address or an unparsable one: nothing to compare
	}
	if l.Addr.Addr == ip {
		return nil
	}
	for _, s := range l.Secondary {
		if s.Addr == ip {
			return nil
		}
	}
	return []Row{{"warn", "lock-out", "your ssh session uses " + local + " on " + nic.Name + ", but the configuration gives that interface " + l.Addr.String() + ": reconnect on the new address after the takeover (the dead-man timer returns the old one if you cannot)"}}
}

// linkIs reports whether the declared link l is the physical interface nic: by MAC, by kernel name (match.name) or by the name the config gives it.
func linkIs(m *model.Model, l model.Link, nic NIC) bool {
	if l.Name == "" && l.Mac == "" && l.MatchName == nil && l.Via == nil {
		return false
	}
	if l.Mac != "" && strings.EqualFold(l.Mac, nic.MAC) {
		return true
	}
	if l.MatchName != nil && *l.MatchName == nic.Name {
		return true
	}
	return l.Mac == "" && l.MatchName == nil && l.Via == nil && l.Name == nic.Name
}

// mentioned is true when any declared link (bond, bridge, vlan or ethernet) or member refers to the interface: the config does something with it.
func mentioned(m *model.Model, nic NIC) bool {
	for _, nl := range m.Links {
		if nl.Name == nic.Name || strings.EqualFold(nl.Mac, nic.MAC) || (nl.MatchName != nil && *nl.MatchName == nic.Name) {
			return true
		}
		for _, mb := range nl.Members {
			if strings.EqualFold(mb.Mac, nic.MAC) || (mb.MatchName != nil && *mb.MatchName == nic.Name) {
				return true
			}
		}
	}
	return false
}
