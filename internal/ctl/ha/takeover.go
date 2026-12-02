// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bufio"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
)

func takeoverSpec() *cli.Spec {
	return &cli.Spec{
		Name: "takeover", Root: cli.RootYes, Help: "shared WAN standby: become active without a witness grant (--force; the other node must be down)",
		Desc: "dmzctl ha takeover --force [--yes]: on the standby, release this node so that it becomes active even though no witness grants it the lease\n" +
			"(the admin override of Q-LEASE-6, 11.14). Refused while the peer is heard on any path: use a planned handover then. Two active nodes are\n" +
			"possible if the other node is only cut off from you and still reaches the WAN, so the command asks you to confirm that it is down (--yes for scripts).\n" +
			"The takeover is logged with who ran it.\n",
		Flags: []*cli.Flag{
			{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "required: say that you mean to override the lease"},
			{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask whether the other node is down"},
		},
		Run: runTakeover,
	}
}

// runTakeover is `dmzctl ha takeover --force` (11.14, Q-LEASE-6 rule 4): confirm, then one guard request carrying who asked.
func runTakeover(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if m.Ha == nil || m.Ha.Shared == nil {
		return c.Failf("takeover needs ha.wan.shared (an HA pair with one shared WAN port)")
	}
	if !a.Bool("force") {
		return c.Failf("takeover only exists as an override: run it with --force once you know the other node is down (a planned handover is `dmzctl ha failover` on the active node)")
	}
	if !a.Bool("yes") {
		c.Printf("Force this node active without a witness grant? Two active nodes are possible if the other node is only cut off from you.\nIs the other node down or cut off from the WAN? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if s := strings.ToLower(strings.TrimSpace(line)); s != "y" && s != "yes" {
			return c.Failf("not confirmed: nothing changed")
		}
	}
	who := c.Env("SUDO_USER")
	if who == "" {
		who = c.Env("USER")
	}
	if who == "" {
		who = "root"
	}
	ans, err := GuardCall(c, map[string]any{"cmd": "takeover", "force": true, "who": who})
	if err != nil {
		return c.Fail(err)
	}
	c.Println(ans.Message)
	if ans.OK {
		return 0
	}
	return 1
}
