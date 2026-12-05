// SPDX-License-Identifier: GPL-2.0-only

// Package change is `dmzctl change` (R-CLI-91, Q-CLI-19): the one cycle every write goes through: validate, show the plan, apply under the
// rollback window, then ask "Keep this change?". `dmzctl undo` is in package backup beside the restore points it uses.
package change

import (
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/addr"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/dhcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/dns"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/fw"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func init() { cli.Register(Spec()) }

// Spec is the `change` command: a command that also has subcommands (`change keep`).
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "change", Root: cli.RootYes,
		Help: "validate, show, apply and keep or roll back a change to the configuration",
		Desc: "dmzctl change [FILE] [--check] [--window MIN] [--yes]: the change cycle.\n\n" +
			"It validates the configuration (FILE, or the one in use), applies it under the rollback window (R-APPLY-52) and, at a terminal, asks\n" +
			"\"Keep this change?\": y keeps it, n rolls it back now, no answer rolls it back at the deadline. Without a terminal it behaves like\n" +
			"`dmzctl apply`: it arms the window and says to run `dmzctl change keep` (--yes keeps it at once, for scripts).\n" +
			"A FILE other than the one in use is validated first and becomes the configuration when the change is kept; a rolled-back change leaves\n" +
			"dmzd.yml as it was. --check stops before applying and prints the plan.\n" +
			"--stage validates the configuration and keeps it as a draft, applying nothing; `dmzctl change` with no FILE then applies the draft as\n" +
			"one plan (R-CLI-96); --discard drops it.\n" +
			"`dmzctl change keep` keeps the change that waits, from this or another session. Go back with `dmzctl undo`.\n",
		Flags: []*cli.Flag{
			{Names: []string{"--check"}, Dest: "check", Kind: cli.Bool, Help: "validate and show the plan; change nothing"},
			{Names: []string{"--window"}, Dest: "window", Kind: cli.Int, Metavar: "MIN", Help: "the rollback window in minutes (1 to 60; default 5)"},
			{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "keep the change at once; ask nothing"},
			{Names: []string{"--stage"}, Dest: "stage", Kind: cli.Bool, Help: "validate and keep the configuration as a draft; apply nothing"},
			{Names: []string{"--discard"}, Dest: "discard", Kind: cli.Bool, Help: "remove the staged draft"},
		},
		Args: []*cli.Arg{{Name: "file", N: cli.Optional, Help: "the configuration to install (default: the one in use)"}},
		Subs: append([]*cli.Spec{
			{Name: "keep", Root: cli.RootYes, Help: "keep the change that waits (cancels the rollback timer)", Run: cli.ConfirmPending},
		}, objectEdits()...),
		Run: run,
	}
}

// objectEdits are the edits of one object each, under the change cycle (R-CLI-93): the commands of `fw forward`, `fw snat`, `addr`, `dhcp reserve`
// and `dns override`, unchanged but for the question "Keep this change?" after the apply. The old names stay and ask nothing.
func objectEdits() []*cli.Spec {
	reserve := cli.UnderChange(find(dhcp.Spec(), "reserve"), "add")
	dnsOverride := dns.Spec()
	return []*cli.Spec{
		zoneSpec(),
		forwardSpec(),
		cli.UnderChange(find(fw.Spec(), "snat"), "snat", "add", "rm"),
		cli.UnderChange(addr.Spec(), "address", "add", "rm"),
		{Name: "reserve", Help: "static DHCP reservations", Subs: []*cli.Spec{reserve}},
		{Name: "dns", Help: "local DNS names and domains", Subs: []*cli.Spec{
			cli.UnderChange(find(find(dnsOverride, "override"), "host"), "host", "add", "rm"),
			cli.UnderChange(find(find(dnsOverride, "override"), "zone"), "zone", "add", "rm"),
		}},
	}
}

func find(s *cli.Spec, name string) *cli.Spec {
	for _, sub := range s.Subs {
		if sub.Name == name {
			return sub
		}
	}
	panic("change: no command " + name + " in " + s.Name)
}

// draftFile is the staged draft (R-CLI-96).
func draftFile(c *cli.Ctx) string { return c.RP(paths.StateDir + "/change-draft.yml") }

func run(c *cli.Ctx, a *cli.Args) int {
	inUse := c.ConfigPath(a)
	path := inUse
	draft := draftFile(c)
	if a.Bool("discard") {
		if err := os.Remove(draft); err != nil {
			if os.IsNotExist(err) {
				c.Println("no staged draft")
				return 0
			}
			return c.Failf("cannot remove %s: %s", draft, cli.ErrText(err))
		}
		c.Println("the staged draft is discarded")
		return 0
	}
	if a.Bool("stage") && (a.Bool("check") || a.Bool("yes") || a.Has("window")) {
		return c.Failf("--stage applies nothing: do not combine it with --check, --yes or --window")
	}
	if a.Bool("stage") && a.Str("file") == "" {
		return c.Failf("--stage needs the FILE to stage: dmzctl change FILE --stage")
	}
	staged := false
	if a.Str("file") == "" && !a.Bool("stage") {
		if _, err := os.Stat(draft); err == nil {
			path, staged = draft, true
			c.Println("applying the staged draft (dmzctl change --discard drops it)")
		}
	}
	if f := a.Str("file"); f != "" {
		path = f
		if _, err := os.Stat(f); err != nil {
			return c.Failf("%s: %s (a subcommand? dmzctl change -h)", f, cli.ErrText(err))
		}
	}
	if rc := cli.ValidateFile(c, path); rc != 0 {
		return rc
	}
	if a.Bool("stage") {
		doc, err := config.ReadFile(path)
		if err != nil {
			return c.Failf("cannot read %s: %s", path, cli.ErrText(err))
		}
		if err := os.MkdirAll(filepath.Dir(draft), 0o755); err != nil {
			return c.Fail(err)
		}
		if err := os.WriteFile(draft, doc, 0o600); err != nil {
			return c.Failf("cannot write %s: %s", draft, cli.ErrText(err))
		}
		c.Println("staged: nothing is applied; `dmzctl change` applies it, `dmzctl change --discard` drops it")
		return 0
	}
	if a.Bool("check") {
		return cli.ApplyConfig(c, path, cli.ApplyOpts{Check: true})
	}
	o := cli.ApplyOpts{Daemon: true, Keep: true, ConfirmNow: a.Bool("yes") || c.Env("DMZ_CONFIRM_NOW") != "", WindowMinutes: a.Int("window")}
	if path == inUse {
		return cli.ApplyConfig(c, path, o)
	}
	doc, err := config.ReadFile(path)
	if err != nil {
		return c.Failf("cannot read %s: %s", path, cli.ErrText(err))
	}
	rc := cli.ApplyDocument(c, doc, o)
	if staged && rc == 0 {
		_ = os.Remove(draft)
	}
	return rc
}
