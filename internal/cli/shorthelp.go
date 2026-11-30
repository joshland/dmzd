// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"fmt"
	"strings"
)

// helpLine is one command of the short help: the task group it is in (only on the first line of a group) and what it is for.
type helpLine struct{ Task, Name, Text string }

// shortHelpLines are the commands of the short top-level help, grouped by the admin's task (R-CLI-90, Q-CLI-19, CLI-REVIEW.md 3.4). They are
// today's command names; the verbs of the review (change, undo) come with the verb map. A test fails when a name is not a top-level command.
var shortHelpLines = []helpLine{
	{"Bring up", "setup", "the dialog that writes gateway.yml"},
	{"", "takeover", "hand this box's network to dmzd (help bootstrap)"},
	{"Look", "status", "one screen: links, services, HA, VPN"},
	{"", "doctor", "check everything and say what is wrong"},
	{"Change", "validate", "check gateway.yml"},
	{"", "apply", "apply it (apply --check shows the plan first)"},
	{"", "confirm", "keep the change; without it, it rolls back"},
	{"Undo", "restore", "go back to a restore point (help dr)"},
	{"Migrate", "migrate", "convert an OPNsense/pfSense export, check it"},
	{"Pair", "ha", "make, watch and steer an HA pair"},
	{"Secrets", "secret", "set and check the secret files"},
	{"VPN", "vpn", "WireGuard users and sites"},
}

// ShortHelpNames are the top-level commands the short help names.
func ShortHelpNames() []string {
	out := make([]string, len(shortHelpLines))
	for i, l := range shortHelpLines {
		out[i] = l.Name
	}
	return out
}

// ShortHelp is what `dmzctl`, `dmzctl -h` and `dmzctl help` print (R-CLI-90): one screen, the commands by task, where root is needed and where
// the rest is.
func ShortHelp(prog string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s [-c FILE] [--host [USER@]HOST] COMMAND ...\n\n", prog)
	b.WriteString("Operate and inspect the dmz firewall/router.\n\n")
	for _, l := range shortHelpLines {
		fmt.Fprintf(&b, "  %-10s %-10s %s\n", l.Task, l.Name, l.Text)
	}
	b.WriteString("\nMost commands need root; " + prog + " says so (run them with sudo).\n")
	b.WriteString("--host HOST runs one on that box over ssh: no root needed here.\n")
	b.WriteString("More: " + prog + " help advanced (the other commands), " + prog + " help --all,\n")
	b.WriteString("      " + prog + " help TOPIC (bootstrap, dr, emergency), " + prog + " COMMAND -h.\n")
	return b.String()
}

// AdvancedHelp lists the top-level commands of root that the short help leaves out, with their one-line help (`dmzctl help advanced`,
// R-CLI-90). They are typed as before; advanced is a section of the help, not a prefix (CLI-REVIEW.md open point 4).
func AdvancedHelp(root *Spec) string {
	short := map[string]bool{}
	for _, n := range ShortHelpNames() {
		short[n] = true
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: the other commands (typed as they are; %s COMMAND -h for one of them)\n\n", root.Name, root.Name)
	for _, s := range root.Subs {
		if !short[s.Name] {
			help, _, _ := strings.Cut(s.Help, "\n")
			fmt.Fprintf(&b, "  %-12s %s\n", s.Name, help)
		}
	}
	fmt.Fprintf(&b, "\n%s help --all: every command and the global options in one list.\n", root.Name)
	return b.String()
}
