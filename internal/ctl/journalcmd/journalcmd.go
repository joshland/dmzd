// SPDX-License-Identifier: GPL-2.0-only

// Package journalcmd is `dmzctl journal` (R-LOG-12, Q-LOG-3): switch the operations journal on or off, show its state, and read it.
package journalcmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
)

func init() { cli.Register(Spec()) }

var geteuid = os.Geteuid

// Spec is the `journal` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "journal", Root: cli.RootYes, Help: "the operations journal: every dmzd command and what it ran, for field debugging (off by default)",
		Desc: "dmzctl journal: when on, every run of dmzctl, dmz-setup, dmz-client and the takeover, and every command the daemon's applies run, is one JSON line in " +
			journal.Dir + " (mode 0600, " + strconv.Itoa(journal.KeepDays) + " days). It works before a configuration exists. DMZ_JOURNAL=1 switches it on for one command.\n" +
			"It never holds a secret: stdin and the output of key-printing commands are not recorded, and secret-named arguments are blanked (R-LOG-12).\n",
		Run: status,
		Subs: []*cli.Spec{
			{Name: "on", Help: "switch the journal on (root)", Run: on},
			{Name: "off", Help: "switch the journal off (root); the files already written stay", Run: off},
			{Name: "status", Help: "is it on, since when, and where the files are", Run: status},
			{Name: "show", Help: "print the journal (newest last)", Run: show, Flags: []*cli.Flag{
				{Names: []string{"--since"}, Dest: "since", Kind: cli.String, Metavar: "DURATION", Help: "only the last DURATION (30m, 2h, 1d); default: all"},
				{Names: []string{"--op"}, Dest: "op", Kind: cli.String, Metavar: "ID", Help: "only one run (the id in the second column)"},
				{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "the raw JSON lines"},
			}},
		},
	}
}

func needRoot(c *cli.Ctx, what string) bool {
	if c.Root() == "" && geteuid() != 0 {
		c.Failf("journal %s needs root: run: sudo dmzctl journal %s", what, what)
		return false
	}
	return true
}

func on(c *cli.Ctx, a *cli.Args) int {
	if !needRoot(c, "on") {
		return 1
	}
	by := "dmzctl journal on"
	if u := c.Env("SUDO_USER"); u != "" {
		by += " (sudo by " + u + ")"
	}
	if err := journal.SwitchOn(c.Root(), c.Now(), by); err != nil {
		return c.Fail(err)
	}
	c.Printf("journal on: every dmzd command is recorded in %s (dmzctl journal show; off with dmzctl journal off)\n", journal.Dir)
	return 0
}

func off(c *cli.Ctx, a *cli.Args) int {
	if !needRoot(c, "off") {
		return 1
	}
	if err := journal.SwitchOff(c.Root()); err != nil {
		return c.Fail(err)
	}
	c.Printf("journal off; the files in %s stay (%d days)\n", journal.Dir, journal.KeepDays)
	return 0
}

func status(c *cli.Ctx, a *cli.Args) int {
	st := journal.Status(c.Root())
	if !st.On {
		c.Printf("journal: off (switch it on with: sudo dmzctl journal on)\n")
	} else {
		c.Printf("journal: on since %s (%s)\n", st.Since.Local().Format("2006-01-02 15:04 MST"), st.By)
	}
	if v := c.Env("DMZ_JOURNAL"); v != "" {
		c.Printf("DMZ_JOURNAL=%s is set in this environment and overrides the switch\n", v)
	}
	c.Printf("files: %s\n", journal.Dir)
	return 0
}

func parseSince(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return time.Time{}, fmt.Errorf("--since %q: a duration such as 30m, 2h or 1d", s)
		}
		return now.Add(-time.Duration(n) * 24 * time.Hour), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return time.Time{}, fmt.Errorf("--since %q: a duration such as 30m, 2h or 1d", s)
	}
	return now.Add(-d), nil
}

func show(c *cli.Ctx, a *cli.Args) int {
	since, err := parseSince(a.Str("since"), c.Now())
	if err != nil {
		return c.Fail(err)
	}
	es, err := journal.Read(c.Root(), since, a.Str("op"))
	if err != nil {
		return c.Failf("cannot read %s: %v (run with sudo)", journal.Dir, err)
	}
	if len(es) == 0 {
		if !journal.Status(c.Root()).On {
			c.Println("the journal is empty and off (sudo dmzctl journal on)")
		} else {
			c.Println("nothing recorded in that window")
		}
		return 0
	}
	for _, e := range es {
		if a.Bool("json") {
			b, _ := json.Marshal(e)
			c.Println(string(b))
			continue
		}
		c.Println(journal.Format(e))
	}
	return 0
}
