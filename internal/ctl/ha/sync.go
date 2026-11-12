// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// `dmzctl ha sync` (Q-HA-12, R-HA-18): the switch that turns the node-to-node sync off on purpose (a stepped migration, an A/B test) and the status of the last attempts.

func syncSpec() *cli.Spec {
	return &cli.Spec{
		Name: "sync", Help: "the sync with the peer: status, off (for a stepped migration or an A/B test), on",
		Subs: []*cli.Spec{
			{Name: "status", Help: "is sync on, and what did the last push and key sync do", Run: runSyncStatus},
			{Name: "off", Help: "switch sync off on this node: nothing is pushed to it, it pushes nothing, it pulls no keys; the drift is shown as intended",
				Flags: []*cli.Flag{{Names: []string{"--reason"}, Dest: "reason", Kind: cli.String, Help: "why (shown in the status, the doctor and the refusals)"}}, Run: runSyncOff},
			{Name: "on", Help: "switch sync back on", Run: runSyncOn},
		},
	}
}

func runSyncStatus(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	printSync(c)
	return 0
}

func runSyncOff(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	by := c.Env("SUDO_USER")
	if by == "" {
		by = c.Env("USER")
	}
	if by == "" {
		by = "root"
	}
	if err := api.SetSyncHold(c.Root(), true, a.Str("reason"), by); err != nil {
		return c.Fail(err)
	}
	c.Println("sync is now OFF on this node: nothing is pushed to it, it pushes nothing, it pulls no keys. The nodes will differ; `dmzctl ha status` and the doctor say so as intended, with your reason.")
	c.Println("Switch it on again with `dmzctl ha sync on` when the stepped change or the test is done, then push from the node that is right.")
	return 0
}

func runSyncOn(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	if err := api.SetSyncHold(c.Root(), false, "", ""); err != nil {
		return c.Fail(err)
	}
	c.Println("sync is ON again on this node. If the nodes differ now, `dmzctl doctor` shows how; push the shared sections from the node that is right.")
	return 0
}

// printSync is the sync part of `ha status` and of `ha sync status`.
func printSync(c *cli.Ctx) {
	h, err := api.ReadSyncHold(c.Root())
	if err != nil {
		c.Printf("  sync             unknown (%v)\n", err)
		return
	}
	if h.Off {
		c.Printf("  sync             OFF: %s\n", strings.TrimSuffix(strings.TrimPrefix(h.Message(), "sync is switched off on this node"), "; `dmzctl ha sync on` switches it back on"))
	} else {
		c.Println("  sync             on")
	}
	res, err := api.ReadSyncResults(c.Root())
	if err != nil {
		c.Printf("  last sync        unknown (%v)\n", err)
		return
	}
	kinds := make([]string, 0, len(res))
	for k := range res {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		r := res[k]
		ago := c.Now().Sub(r.At).Round(time.Second)
		if r.OK {
			c.Printf("  last %-12s ok, %s ago\n", k, ago)
			continue
		}
		c.Printf("  last %-12s FAILED %s ago (%s)\n", k, ago, r.Cause)
		c.Printf("    %s\n", r.Error)
	}
}
