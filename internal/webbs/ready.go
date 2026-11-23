// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"fmt"
	"strings"
)

// ReadyInfo is what the start-up display shows (R-WEB-28).
type ReadyInfo struct {
	Version      string
	Addr         string // host:port the page listens on
	Network      bool   // a network address (false: loopback, which needs an ssh forward)
	Fingerprint  string
	LoginCode    string
	NoPairing    bool   // pairing was not asked for (no interface chosen, no --pair, no --node)
	PairOn       bool   // the pairing channel is up
	PairCode     string // this node's pairing code, shown when PairOn
	PairErr      error  // why it is not up, when it was asked for
	FixFlag      bool   // --fix was given
	Nodes        []Peer // the peers named with --node
	NodeProblems []string
}

// RenderReady is the start-up display: the page and its codes first, then the pairing line (ON with its code, or OFF with the cause, the tag and what to run),
// then what the admin can do next. Plain text, the labels in a column.
func RenderReady(r ReadyInfo) string {
	var b strings.Builder
	row := func(label, text string, more ...string) {
		fmt.Fprintf(&b, "  %-13s %s\n", label, text)
		for _, m := range more {
			fmt.Fprintf(&b, "  %-13s %s\n", "", m)
		}
	}
	fmt.Fprintf(&b, "dmzd-webbs %s is ready.\n\n", r.Version)
	row("Web page", "https://"+r.Addr+"/")
	if !r.Network {
		row("", "(loopback: from your workstation run  ssh -L 8444:"+r.Addr+" <this box>  and open https://127.0.0.1:8444/)")
	} else {
		row("", "(a network address: anyone who can reach it can try the login code)")
	}
	row("Login code", r.LoginCode, "type it in the browser")
	row("Certificate", "SHA-256 "+r.Fingerprint, "the browser will warn about it: compare its fingerprint with this one")
	b.WriteString("\n")
	switch {
	case r.PairOn:
		row("Pairing", "ON   this node's pairing code: "+r.PairCode,
			"give it to the admin of the other node. Here, type  pair  (or use \"Find peer\" in the browser).")
	case r.PairErr != nil:
		var np *PairNotOffered
		if errors.As(r.PairErr, &np) && len(np.Diags) > 0 {
			var fixes []string
			for _, d := range np.Diags {
				head := d.Iface + ": no IPv6 link-local address"
				if d.Tag != "" {
					head += "  [" + d.Tag + "]"
				}
				row("Pairing", "OFF  "+head, "cause: "+d.Cause)
				if d.Tag != "" {
					row("", "about it: docs/admin/config-defects/"+d.Tag+".md")
				}
			}
			fixes = FixCommands(r.PairErr)
			if len(fixes) > 0 {
				row("", "to fix it, run:")
				for _, f := range fixes {
					row("", "    "+f)
				}
				if r.FixFlag {
					row("", "--fix was given: you will be asked below before anything is run with sudo.")
				} else {
					row("", "or type  fix  here (or start with --fix): it shows these and asks before running them with sudo.")
				}
			}
			row("", "no restart is needed: dmzd-webbs looks again every few seconds and says when pairing starts. Do not press Ctrl-Z; use another terminal.")
		} else {
			row("Pairing", "OFF  "+r.PairErr.Error())
		}
	default:
		row("Pairing", "OFF  not asked for", "choose a network interface at the menu, or give --pair IFACE or --node ADDRESS, to pair with the other node")
	}
	for _, n := range r.Nodes {
		row("Named peer", n.Addr, "(--node)")
	}
	for _, p := range r.NodeProblems {
		row("--node", p)
	}
	return b.String()
}
