// SPDX-License-Identifier: GPL-2.0-only

// Package expire is `dmzctl expire` (R-CLI-38): the pending expiries of runtime switches, and the step that reverts the ones that are due. The daemon runs
// `dmzctl expire run` when something is due; an admin can run it too.
package expire

import (
	"fmt"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/monitor"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func init() {
	cli.Register(&cli.Spec{Name: "expire", Root: cli.RootYes, Help: "runtime switches that revert by themselves (monitor on --for, dns override --for)", Run: List, Subs: []*cli.Spec{
		{Name: "list", Help: "the pending expiries (default)", Run: List},
		{Name: "run", Help: "revert every switch whose time has come (the daemon does this by itself)", Run: Run},
	}})
}

func store(c *cli.Ctx) *expiry.Store { return &expiry.Store{Path: c.RP(paths.ExpiryFile)} }

// List is `dmzctl expire [list]`.
func List(c *cli.Ctx, a *cli.Args) int {
	l, err := store(c).List()
	if err != nil {
		return c.Fail(err)
	}
	if len(l) == 0 {
		c.Println("no expiry pending")
		return 0
	}
	rows := [][]string{{"SWITCH", "NAME", "WHEN"}}
	for _, e := range l {
		rows = append(rows, []string{e.Kind, e.Target, expiry.Left(e, c.Now())})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	return 0
}

// Run is `dmzctl expire run`: each due switch is reverted by the command that would have done it by hand, and its record goes only when that worked; one
// line per switch says what happened (the daemon's log keeps it). A failure leaves the record, so the next round tries again. Exit 1 when one failed.
func Run(c *cli.Ctx, a *cli.Args) int {
	st := store(c)
	failed := 0
	for _, e := range st.Due(c.Now()) {
		var err error
		switch e.Kind {
		case expiry.Monitor:
			err = revertMonitor(c, a)
		case expiry.DNSHost:
			err = revertDNS(c, a, "host", e.Target)
		case expiry.DNSZone:
			err = revertDNS(c, a, "zone", e.Target)
		default:
			err = fmt.Errorf("unknown switch %q", e.Kind)
		}
		if err != nil {
			failed++
			c.Printf("expiry of %s %s (due %s): NOT reverted: %v\n", e.Kind, e.Target, e.Deadline.Format(time.RFC3339), err)
			continue
		}
		if _, cerr := st.Cancel(e.Kind, e.Target); cerr != nil {
			c.Printf("expiry of %s %s: reverted, but the record could not be removed: %v\n", e.Kind, e.Target, cerr)
			failed++
			continue
		}
		c.Printf("expiry of %s %s (due %s): reverted\n", e.Kind, e.Target, e.Deadline.Format(time.RFC3339))
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// revertMonitor puts accounting and timestamps back to what gateway.yml says (monitor.detail), not blindly off: the configured value is what a reboot or an apply gives.
func revertMonitor(c *cli.Ctx, a *cli.Args) error {
	want := false
	if m, err := status.LoadModel(c.ConfigPath(a)); err == nil {
		want = m.MonitorDetail
	}
	return monitor.SetState(c, want)
}

// revertDNS removes the override with the command an admin would use, so the file, the live table and the HA note behave as they do by hand. A switch that is
// already gone counts as reverted.
func revertDNS(c *cli.Ctx, a *cli.Args, kind, name string) error {
	var out, errb bytesBuf
	sub := *c
	sub.Stdout, sub.Stderr = &out, &errb
	argv := []string{"-c", c.ConfigPath(a), "dns", "override", kind, "rm", name}
	if rc := cli.Execute(&sub, cli.Root(c.Prog), argv); rc != 0 {
		if strings.Contains(errb.String(), "no "+kind+" override") {
			return nil
		}
		return fmt.Errorf("dmzctl %v: exit %d: %s", argv, rc, errb.String())
	}
	return nil
}

type bytesBuf struct{ b []byte }

func (x *bytesBuf) Write(p []byte) (int, error) { x.b = append(x.b, p...); return len(p), nil }
func (x *bytesBuf) String() string              { return string(x.b) }
