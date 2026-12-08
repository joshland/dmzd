// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bufio"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// `dmzctl ha seal on|off|status` (R-HA-52, R-HA-53; Q-CLI-22): this node's lock on the pair's secrets. Per node, on disk, apart from maintenance (R-HA-6).

func sealSpec() *cli.Spec {
	return &cli.Spec{
		Name: "seal", Help: "lock this node's pair secrets against being overwritten (on|off|status)",
		Desc: "While the seal is on, `bootstrap --join`, `bootstrap --rotate-ha-secret`, `secret set|generate` on the pair's files, `ha pair` re-pairing and `ha add --force` " +
			"refuse and name `" + sealflag.Command + "`; apply, failover, maintenance, status and diagnosis stay allowed. The flag is this node's alone (" + paths.HASealFile +
			"), survives a reboot and is never moved by a failover. bootstrap and ha add seal the node whose node.yml role is primary when pairing completes; nothing seals the secondary. " +
			"`off` asks for this node's host name (--yes skips the question, for automation); every change is a line in " + paths.HAPairLog + ".",
		Args: []*cli.Arg{{Name: "mode", N: cli.One, Choices: []string{"on", "off", "status"}}},
		Flags: []*cli.Flag{
			{Names: []string{"--yes", "-y"}, Dest: "yes", Kind: cli.Bool, Help: "off: do not ask for the host name (automation only)"},
		},
		Run: runSeal,
	}
}

func sealWho(c *cli.Ctx) string {
	if u := c.Env("SUDO_USER"); u != "" {
		return u
	}
	return "root"
}

func runSeal(c *cli.Ctx, a *cli.Args) int {
	m, err := haOn(c, a)
	if err != nil {
		return c.Fail(err)
	}
	file, logf := c.RP(paths.HASealFile), c.RP(paths.HAPairLog)
	st, rerr := sealflag.Read(file)
	if rerr != nil {
		c.Printf("warning: %v\n", rerr)
	}
	switch a.Str("mode") {
	case "status":
		if !st.Sealed {
			c.Println("seal         off (this node's pair secrets can be changed)")
			return 0
		}
		c.Printf("seal         ON since %s", st.At)
		if st.By != "" {
			c.Printf(" by %s", st.By)
		}
		if st.How != "" {
			c.Printf(" (%s)", st.How)
		}
		c.Printf("\n             `%s` lifts it (this node only; the peer has its own)\n", sealflag.Command)
	case "on":
		if st.Sealed && rerr == nil {
			c.Println("seal already on")
			return 0
		}
		if err := sealflag.Set(file, true, c.Now(), sealWho(c), "manual"); err != nil {
			return c.Failf("cannot write %s: %v (run as root)", file, err)
		}
		sealflag.Log(logf, c.Now(), "seal on (manual, "+sealWho(c)+")")
		c.Println("seal on: this node's pair secrets are locked")
	case "off":
		if !st.Sealed {
			c.Println("seal already off")
			return 0
		}
		if !a.Bool("yes") {
			c.Printf("This lets the pair's secrets and pin be overwritten. Type %s to confirm: ", m.Hostname)
			line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != m.Hostname {
				return c.Failf("not confirmed: the seal stays on")
			}
		}
		if err := sealflag.Set(file, false, c.Now(), sealWho(c), "manual"); err != nil {
			return c.Failf("cannot write %s: %v (run as root)", file, err)
		}
		how := ""
		if a.Bool("yes") {
			how = ", --yes"
		}
		sealflag.Log(logf, c.Now(), "seal off (manual, "+sealWho(c)+how+")")
		c.Println("seal off: this node's pair secrets can be changed; `dmzctl ha seal on` locks them again")
	}
	return 0
}
