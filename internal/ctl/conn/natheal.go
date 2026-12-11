// SPDX-License-Identifier: GPL-2.0-only

package conn

import (
	"context"
	"errors"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/halog"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// NatExec is natleak.Exec over the command's runner: stdout, or an error that carries the tool's stderr (conntrack's "0 flow entries" included).
func NatExec(c *cli.Ctx, timeout time.Duration) natleak.Exec {
	return func(_ context.Context, argv ...string) (string, error) {
		r := c.ExecRaw(timeout, apply.Cmd{Argv: argv})
		if r.Err != nil {
			return r.Stdout, r.Err
		}
		return r.Stdout, nil
	}
}

// cmdNatHeal is `dmzctl conn nat-heal [--check] [--why TEXT]` (R-NAT-9): the conntrack entries that send a LAN source out of the WAN without NAT are
// deleted (with --check only listed). The HA notify script, the shared WAN's dhcpcd hook and the apply run it; it prints one summary line and logs it
// (tag dmz-nat) when it found something.
func cmdNatHeal(c *cli.Ctx, a *cli.Args) int {
	t0 := time.Now()
	m, err := ctlnet.LoadModel(c, a)
	load := time.Since(t0)
	if err != nil {
		return c.Fail(err)
	}
	s, ok := natleak.ScopeOf(m)
	if !ok {
		c.Println("nat-heal: no zone reaches the WAN, so nothing is translated: nothing to do")
		return 0
	}
	run := NatExec(c, 20*time.Second)
	why := a.Str("why")
	if why == "" {
		why = "dmzctl"
	}
	if a.Bool("check") {
		r, err := natleak.Find(c.Ctx, run, s)
		if err != nil {
			return c.Fail(cli.Errorf("%v (need root?)", err))
		}
		r.Why = why
		for _, f := range r.Found {
			c.Println(f.String())
		}
		if len(r.Found) == 0 {
			c.Println(r.Summary())
		}
		return 0
	}
	var logf func(string)
	if a.Str("why") != "" { // the HA notify step and the dhcpcd hook: a takeover step, so the line goes to the HA log file, never the journal (R-HA-56, report-129)
		logf = func(line string) { halog.Append(c.RP(paths.HALogFile), natleak.Tag, line) }
	}
	r, err := natleak.HealTimed(c.Ctx, run, s, why, load, logf)
	if err != nil {
		return c.Fail(cli.Errorf("%v (need root?)", err))
	}
	if a.Str("why") != "" { // the HA notify step and the dhcpcd hook: every heal on a takeover path is timed in the journal (Q-HA-47)
		natleak.LogTiming(c.Ctx, run, r, logf)
	}
	c.Println(r.Summary() + " " + r.Timing())
	if len(r.Failed) > 0 {
		return c.Fail(errors.New("some entries could not be deleted"))
	}
	return 0
}
