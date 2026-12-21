// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// `dmzctl ha hold on|off|status` (R-HA-59; Q-HA-60): the persistent hold. Set by dmzctl only, on disk, released by typing the host name.

const keepalivedConf = "/etc/keepalived/keepalived.conf"

func holdSpec() *cli.Spec {
	return &cli.Spec{
		Name: "hold", Help: "keep every shared address of this node offline, across reboots (on|off|status)",
		Desc: "While the hold is on this node brings up none of its shared addresses (the VIPs, the shared WAN address): keepalived tracks " + paths.HAHeldFile +
			" with weight 0, so the node is in FAULT from the moment keepalived starts, also after a reboot, and its peer (if any) carries the traffic. " +
			"It works before a pair exists (a node migrated beside the old pair, Q-HA-60), when it is only shown. dmzd never releases it by itself; " +
			"`off` asks for this node's host name (--yes skips the question, for automation). Every change is a line in " + paths.HAPairLog + ".",
		Args: []*cli.Arg{{Name: "mode", N: cli.One, Choices: []string{"on", "off", "status"}}},
		Flags: []*cli.Flag{
			{Names: []string{"--yes", "-y"}, Dest: "yes", Kind: cli.Bool, Help: "off: do not ask for the host name (automation only)"},
		},
		Run: runHold,
	}
}

// HoldLine is the status line of the hold, "" when it is off (ha status, the MOTD).
func HoldLine(st holdflag.State, now time.Time) string {
	if !st.On {
		return ""
	}
	s := "hold         ON: no shared address on this node (VIPs, shared WAN), across reboots"
	if !st.Since.IsZero() {
		s += "; since " + st.Since.UTC().Format("2006-01-02 15:04") + " UTC (" + now.Sub(st.Since).Round(time.Minute).String() + ")"
	}
	return s + "\n             `" + holdflag.Command + "` releases it (asks for the host name)"
}

func runHold(c *cli.Ctx, a *cli.Args) int {
	host := ""
	m, merr := ctlnet.LoadModel(c, a)
	if merr == nil {
		host = m.Hostname
	} else if h, err := os.Hostname(); err == nil {
		host = h
	}
	file, logf := c.RP(paths.HAHeldFile), c.RP(paths.HAPairLog)
	st, rerr := holdflag.Read(file)
	if rerr != nil {
		c.Printf("warning: %v\n", rerr)
	}
	switch a.Str("mode") {
	case "status":
		if l := HoldLine(st, c.Now()); l != "" {
			c.Println(l)
		} else {
			c.Println("hold         off")
		}
	case "on":
		if st.On && rerr == nil {
			c.Println("hold already on")
			return 0
		}
		_, derr := os.Stat(filepath.Dir(file)) // keepalived ignores a track_file whose directory was missing when it loaded
		if err := holdflag.Set(file, true); err != nil {
			return c.Failf("cannot write %s: %v (run as root)", file, err)
		}
		sealflag.Log(logf, c.Now(), "hold on ("+sealWho(c)+")")
		c.Println("hold on: this node brings up no shared address, also after a reboot; `" + holdflag.Command + "` releases it")
		if merr == nil && m.Ha != nil {
			if b, err := os.ReadFile(c.RP(keepalivedConf)); err == nil && !strings.Contains(string(b), paths.HAHeldFile) {
				c.Println("warning: the running keepalived.conf predates the hold and does not track it: run `dmzctl apply` so it takes effect")
			} else if derr != nil {
				c.Println("warning: " + filepath.Dir(paths.HAHeldFile) + " did not exist, so keepalived may not track the hold yet: `systemctl restart keepalived` (this node is held, so it stays BACKUP or FAULT)")
			}
		}
	case "off":
		if !st.On {
			c.Println("hold already off")
			return 0
		}
		if !a.Bool("yes") {
			c.Printf("This lets this node take the shared addresses again. Type %s to confirm: ", host)
			line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
			if host == "" || strings.TrimSpace(line) != host {
				return c.Failf("not confirmed: the hold stays on")
			}
		}
		if err := holdflag.Set(file, false); err != nil {
			return c.Failf("cannot write %s: %v (run as root)", file, err)
		}
		how := ""
		if a.Bool("yes") {
			how = ", --yes"
		}
		sealflag.Log(logf, c.Now(), "hold off ("+sealWho(c)+how+")")
		c.Println("hold off: this node may take the shared addresses again (keepalived decides within seconds)")
	}
	return 0
}
