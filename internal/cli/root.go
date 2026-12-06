// SPDX-License-Identifier: GPL-2.0-only

package cli

import "fmt"

// groups are the command groups of dmzctl, registered by their packages in init functions (cmd/dmzctl blank-imports them).
var groups []*Spec

// Register adds a command or command group to dmzctl.
func Register(s *Spec) { groups = append(groups, s) }

// groupOrder is the order of `dmzctl -h` and of the usage line (13.4 onwards).
var groupOrder = []string{"validate", "apply", "change", "undo", "setup", "status", "monitor", "conn", "dns", "dhcp", "addr", "fw", "ha", "ipv6", "shaping", "vpn"}

// Root is the dmzctl command tree: the core commands and every registered group, in groupOrder (unknown names last, in registration order).
func Root(prog string) *Spec {
	all := append(CoreCommands(), groups...)
	var subs []*Spec
	used := map[*Spec]bool{}
	for _, name := range groupOrder {
		for _, s := range all {
			if s.Name == name && !used[s] {
				subs = append(subs, s)
				used[s] = true
			}
		}
	}
	for _, s := range all {
		if !used[s] {
			subs = append(subs, s)
		}
	}
	return AddCompletion(&Spec{
		Name:  prog,
		Short: ShortHelp(prog),
		Help:  "operate and inspect the gateway",
		Desc:  "dmzctl: operate and inspect the dmz firewall/router.",
		Flags: []*Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: String, Metavar: "FILE", Help: "the configuration file to use (default $DMZ_CONFIG, else /etc/dmz/dmzd.yml, or gateway.yml on a one-file box)"},
			{Names: []string{"--host"}, Dest: "remote_host", Kind: String, Metavar: "[USER@]HOST[:PORT]", Help: "run against the dmzd on that host over SSH (also $DMZCTL_HOST; docs/admin/REMOTE.md)"},
			{Names: []string{"--identity"}, Dest: "remote_identity", Kind: String, Metavar: "FILE", Help: "the SSH key file for --host (default: ssh's own choice; also $DMZCTL_IDENTITY)"}},
		Subs: subs,
	})
}

// AliasOf marks s, registered under its old top-level name, as an alias of newForm (R-CLI-105): every command of the tree runs as before and first prints
// one line naming the new form on stderr.
func AliasOf(s *Spec, newForm string) *Spec {
	var wrap func(x *Spec, form string)
	wrap = func(x *Spec, form string) {
		if run := x.Run; run != nil {
			x.Run = func(c *Ctx, a *Args) int {
				fmt.Fprintf(c.Stderr, "note: this is now `%s`; the old name stays for now\n", form)
				return run(c, a)
			}
		}
		for _, sub := range x.Subs {
			wrap(sub, form+" "+sub.Name)
		}
	}
	wrap(s, newForm)
	return s
}
