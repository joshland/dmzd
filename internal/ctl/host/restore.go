// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// R-CLI-52 F2, R-CLI-53 (field incident 2026-11-21): the rollback is synchronous and verified. The script runs to its end before the timer is stopped, and the
// way back is checked against what the box had before the takeover (its default route and the static addresses of its physical NICs); a mismatch runs the
// live-restore part once more and, if it is still wrong, says so loudly. The takeover keeps the snapshot in memory and writes a copy for `host rollback`.
const (
	SnapshotFile    = "/var/lib/dmz/takeover-snapshot.json"
	LiveRestoreFile = "/usr/lib/dmz/takeover-live-restore.sh" // the live-restore part of RollbackScript, runnable alone
	rollbackTimeout = 120 * time.Second
)

// restoreWait is the pause before the retry of the live restore (a network manager that has just started may still be touching the links).
var restoreWait = 3 * time.Second

// SnapAddr is one saved static address of a physical NIC.
type SnapAddr struct {
	Dev    string `json:"dev"`
	Prefix string `json:"prefix"`
}

// SnapRoute is the saved default route.
type SnapRoute struct {
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
}

// Snapshot is what the way back is verified against. Default is nil when the box had no static default route (a DHCP one comes back with its client,
// which the takeover cannot promise to the second, so it is not checked).
type Snapshot struct {
	Default *SnapRoute `json:"default,omitempty"`
	Addrs   []SnapAddr `json:"addrs"`
	// Dynamic is the physical NICs that had a DHCP (dynamic) IPv4 address before the takeover (report-86): the way back is complete only when each has an
	// IPv4 address again, which its DHCP client may take some seconds to get.
	Dynamic []string `json:"dynamic,omitempty"`
}

// dhcpWait bounds the wait for a DHCP link's address after the rollback (report-86): dhcpPolls checks, dhcpPoll apart. Tests set dhcpPoll to 0.
var dhcpPolls, dhcpPoll = 15, 2 * time.Second

// takeSnapshot reads the box's physical NICs (the filter of liveRestore: ethernet, not virtual, no dynamic address, global scope) and its default route.
func takeSnapshot(addrJSON, routes4 string) *Snapshot {
	s := &Snapshot{}
	var nics []liveNIC
	if json.Unmarshal([]byte(addrJSON), &nics) != nil {
		return s
	}
	phys := map[string]bool{}
	for _, n := range nics {
		if n.LinkType != "ether" || virtual.MatchString(n.Ifname) || n.Address == "" || !safeName.MatchString(n.Ifname) {
			continue
		}
		v4, v6, dyn4, dyn6 := familyAddrs(n) // report-44: each family on its own
		if dyn4 {
			s.Dynamic = append(s.Dynamic, n.Ifname) // report-86: its address comes back from its DHCP client, and the verification waits for it
		}
		if !dyn4 {
			phys[n.Ifname] = true // its IPv4 default route is checked
			for _, a := range v4 {
				s.Addrs = append(s.Addrs, SnapAddr{n.Ifname, a})
			}
		}
		if !dyn6 {
			for _, a := range v6 {
				s.Addrs = append(s.Addrs, SnapAddr{n.Ifname, a})
			}
		}
	}
	var rs []liveRoute
	if json.Unmarshal([]byte(routes4), &rs) == nil {
		for _, r := range rs {
			if r.Dst == "default" && (r.proto() == "static" || r.proto() == "boot") && phys[r.Dev] {
				if gw, err := netip.ParseAddr(r.Gateway); err == nil {
					s.Default = &SnapRoute{Gateway: gw.String(), Dev: r.Dev}
					break
				}
			}
		}
	}
	return s
}

func writeSnapshot(c *cli.Ctx, s *Snapshot) error {
	p := c.RP(SnapshotFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

// readSnapshot is the copy a previous process wrote; nil when there is none.
func readSnapshot(c *cli.Ctx) *Snapshot {
	b, err := os.ReadFile(c.RP(SnapshotFile))
	if err != nil {
		return nil
	}
	var s Snapshot
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}

// missingNow lists what of the snapshot is not on the box now. A device that no longer exists (renamed by --rename-links) is skipped, as the script skips it.
func missingNow(c *cli.Ctx, s *Snapshot) []string {
	var miss []string
	r := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "addr", "show"))
	var nics []liveNIC
	if r.Err != nil || json.Unmarshal([]byte(r.Stdout), &nics) != nil {
		return []string{"the addresses cannot be read (ip -j addr show failed)"}
	}
	have := map[string]map[string]bool{}
	for _, n := range nics {
		set := map[string]bool{}
		for _, ai := range n.AddrInfo {
			if ip, err := netip.ParseAddr(ai.Local); err == nil {
				set[netip.PrefixFrom(ip, ai.Prefixlen).String()] = true
			}
		}
		have[n.Ifname] = set
	}
	for _, a := range s.Addrs {
		if set, ok := have[a.Dev]; ok && !set[a.Prefix] {
			miss = append(miss, "address "+a.Prefix+" on "+a.Dev)
		}
	}
	for _, d := range s.Dynamic { // report-86: a DHCP link had an IPv4 address before; it must have one again
		if _, ok := have[d]; !ok {
			continue // renamed or gone, as the script skips it
		}
		v4 := false
		for _, n := range nics {
			if n.Ifname != d {
				continue
			}
			for _, ai := range n.AddrInfo {
				v4 = v4 || (ai.Family == "inet" && ai.Scope == "global")
			}
		}
		if !v4 {
			miss = append(miss, "an IPv4 address on "+d+" (it had one from DHCP before the takeover)")
		}
	}
	if d := s.Default; d != nil {
		if _, ok := have[d.Dev]; ok {
			rr := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "route", "show", "default"))
			var rs []liveRoute
			found := false
			if rr.Err == nil && json.Unmarshal([]byte(rr.Stdout), &rs) == nil {
				for _, rt := range rs {
					if rt.Gateway == d.Gateway && rt.Dev == d.Dev {
						found = true
					}
				}
			}
			if !found {
				miss = append(miss, "default route via "+d.Gateway+" dev "+d.Dev)
			}
		}
	}
	return miss
}

// finishRollback is the synchronous, verified rollback shared by the failed-step path of the takeover and `host rollback`: run the script to its end, stop the
// timer and its service, verify against s (nil: nothing to verify against, the script's exit status decides), retry the live restore once, and print the result.
// It reports whether the way back is in place.
func finishRollback(c *cli.Ctx, s *Snapshot) bool {
	rb := c.ExecRaw(rollbackTimeout, applyCmd("sh", RollbackScript))
	for _, u := range []string{Timer + ".timer", Timer + ".service"} {
		c.ExecRaw(15*time.Second, applyCmd("systemctl", "stop", u))
	}
	if s == nil && readBeforeUnits(c) == nil {
		if rb.Err != nil {
			fmt.Fprintf(c.Stderr, "THE ROLLBACK FAILED: %v\nBy hand, at the console: sh %s\n", rb.Err, RollbackScript)
			return false
		}
		fmt.Fprintln(c.Stderr, "note: no snapshot of the previous addresses was found, so the result is not verified")
		return true
	}
	if s == nil {
		s = &Snapshot{}
	}
	miss := missingNow(c, s)
	for i := 0; i < dhcpPolls && len(s.Dynamic) > 0 && len(miss) > 0 && onlyDynamic(miss); i++ { // report-86: give the DHCP clients their time
		if dhcpPoll > 0 {
			time.Sleep(dhcpPoll)
		}
		miss = missingNow(c, s)
	}
	sm, repair := sshMissing(c) // the owner's rule: ssh is as it was after a failed or rolled-back takeover
	miss = append(miss, sm...)
	if rb.Err != nil {
		miss = append(miss, "the rollback script ended with an error: "+rb.Err.Error())
	}
	var lr cli.Result
	if len(miss) > 0 {
		fmt.Fprintf(c.Stderr, "the way back is not complete yet (%s): running the address restore once more\n", strings.Join(miss, "; "))
		if restoreWait > 0 {
			time.Sleep(restoreWait)
		}
		repairSSH(c, repair)
		lr = c.ExecRaw(rollbackTimeout, applyCmd("sh", LiveRestoreFile))
		miss = missingNow(c, s)
		sm, _ = sshMissing(c)
		miss = append(miss, sm...)
		if rb.Err != nil && lr.Err != nil { // the script failed and so does the part that was to repair it
			miss = append(miss, "the address restore failed too: "+lr.Err.Error())
		}
	}
	if len(miss) > 0 {
		if rb.Err != nil {
			fmt.Fprintf(c.Stderr, "THE ROLLBACK ALSO FAILED: %v\n", rb.Err)
		}
		printNotRestored(c, s, miss)
		return false
	}
	what := "the default route and "
	if s.Default == nil {
		what = "no static default route was recorded before the takeover; " // report-106: never claim a route that was not checked
	}
	dyn := ""
	if len(s.Dynamic) > 0 {
		dyn = fmt.Sprintf(" and %d DHCP link(s) (%s) have an IPv4 address again", len(s.Dynamic), strings.Join(s.Dynamic, ", "))
	}
	fmt.Fprintf(c.Stderr, "verified: %s%d static address(es)%s of the previous network are in place, and ssh is as it was (sshd active, port 22 listening, no new drop-policy table)\n", what, len(s.Addrs), dyn)
	return true
}

// onlyDynamic reports whether every missing item is a DHCP link's address (report-86), the only kind worth waiting for.
func onlyDynamic(miss []string) bool {
	for _, m := range miss {
		if !strings.Contains(m, "from DHCP before the takeover") {
			return false
		}
	}
	return true
}

// printNotRestored is the loud block of R-CLI-52 F2: what is missing and the commands to put it back by hand.
func printNotRestored(c *cli.Ctx, s *Snapshot, miss []string) {
	var b strings.Builder
	b.WriteString("\n##############################################################\n#  THE NETWORK WAS NOT RESTORED\n##############################################################\n")
	b.WriteString("The rollback ran, but the box does not have its previous network. Missing:\n")
	for _, m := range miss {
		b.WriteString("  - " + m + "\n")
	}
	b.WriteString("(ssh may be cut too: check sshd and `nft list ruleset`; a table with policy drop on the input hook that you did not have is dmzd's, `nft delete table inet dmz` removes it)\nAt the CONSOLE, run:\n  sh " + RollbackScript + "\n  sh " + LiveRestoreFile + "\nor by hand:\n")
	for _, a := range s.Addrs {
		for _, m := range miss {
			if m == "address "+a.Prefix+" on "+a.Dev {
				fmt.Fprintf(&b, "  ip addr add %s dev %s\n", a.Prefix, a.Dev)
			}
		}
	}
	if d := s.Default; d != nil {
		fmt.Fprintf(&b, "  ip route replace default via %s dev %s\n", d.Gateway, d.Dev)
	}
	fmt.Fprint(c.Stderr, b.String())
}
