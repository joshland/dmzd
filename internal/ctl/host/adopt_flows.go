// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// R-CLI-52 F8 (report-47): the apply sets net.netfilter.nf_conntrack_tcp_loose = 0 on a single node (R-NET, security) and loads a ruleset with
// `ct state invalid drop`. A box with no firewall before the takeover has no conntrack entries for its open TCP connections (a CI runner's, a log
// shipper's, an admin's ssh session), and with loose pickup off conntrack never adopts a flow it did not see begin: every packet of those
// connections becomes INVALID and is dropped, and they hang until TCP gives up (local KVM test V12, rig 1b runs 760 and 763). Before the apply the
// takeover loads a table that only makes conntrack track every packet, while the kernel's loose pickup is still on, and waits AdoptWait so that
// the live connections pass a packet and are adopted as established. The table goes after the apply; the rollback script removes it too.
const AdoptTable = "dmz-adopt"

// AdoptWait is how long live connections get to be adopted (a variable for the tests).
var AdoptWait = 8 * time.Second

const adoptRuleset = `table inet dmz-adopt {
	chain pre {
		type filter hook prerouting priority raw; policy accept;
		ct state new,established,related counter
	}
	chain out {
		type filter hook output priority raw; policy accept;
		ct state new,established,related counter
	}
}
`

// adoptFlows loads the tracking table and waits; a failure is a note, never a stop (the box may have no conntrack module, then there is nothing to adopt).
func adoptFlows(c *cli.Ctx) {
	c.ExecRaw(10*time.Second, applyCmd("modprobe", "nf_conntrack"))
	if r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"nft", "-f", "-"}, Stdin: adoptRuleset}); r.Err != nil {
		c.Printf("note: connection tracking could not be started before the apply (%v): connections open now may stall\n", r.Err)
		return
	}
	c.Journal.Event("step", "takeover: tracking the open connections before the apply")
	adoptSleep(AdoptWait)
}

var adoptSleep = time.Sleep

// dropAdopt removes the tracking table after the apply (its rules are kept by nothing); it never fails the takeover.
func dropAdopt(c *cli.Ctx) bool {
	c.ExecRaw(10*time.Second, applyCmd("nft", "delete", "table", "inet", AdoptTable))
	return true
}
