// SPDX-License-Identifier: GPL-2.0-only

// Package helpcmd is `dmzctl help [TOPIC]` (R-CLI-59) and `dmzctl motd` (R-CLI-60, R-CLI-61). The topic texts are embedded in the binary, so they work on a
// box with no docs. A test walks the command tree and fails when a command named in a topic or the MOTD is not real.
package helpcmd

import (
	"embed"
	"encoding/json"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

//go:embed topics/*.txt
var topicFS embed.FS

// WebbsModeFile is written by dmzd-webbs while webbs mode is on: {"webbs_code":"..","pairing_code":"..","pairing":true|false}.
const WebbsModeFile = "/run/dmz/webbs-mode"

// ProvisionFile is the state of provisioning mode (R-CLI-73); the MOTD shows its URL beside the codes (R-CLI-74). internal/ctl/provision.StateFile is the same path.
const ProvisionFile = "/var/lib/dmz/provision.json"

var topicList = []struct{ Name, Help string }{
	{"bootstrap", "bring a new box under dmzd (host check, takeover, confirm, rollback)"},
	{"dr", "backup, restore and rollback"},
	{"emergency", "the emergency listener, for a box with no management path"},
}

func init() {
	cli.Register(&cli.Spec{
		Name: "help", Help: "the short help; help advanced, help --all, help TOPIC (bootstrap, dr, emergency)",
		Desc: "With no topic, the short help: the commands by task (R-CLI-90). `help advanced` lists the other commands, `help --all` every command and option, " +
			"and a topic prints its text, which is part of the binary (R-CLI-59).",
		Flags: []*cli.Flag{{Names: []string{"--all"}, Dest: "all", Kind: cli.Bool, Help: "every command and the global options in one list"}},
		Args:  []*cli.Arg{{Name: "topic", N: cli.Optional, Complete: []string{"advanced", "bootstrap", "dr", "emergency"}, Help: "advanced, bootstrap, dr or emergency"}},
		Root:  cli.RootNone,
		Run:   runHelp,
	})
	cli.Register(&cli.Spec{
		Name: "motd", Help: "the console login message (R-CLI-60)", Root: cli.RootNone,
		Desc: "Prints the short message shown at a console login: how to bootstrap, how to open an emergency listener, the webbs and pairing codes while webbs mode is on, and a warning when the configuration changed since the last confirmed apply (R-CLI-61).",
		Run:  runMotd,
	})
}

// Topic returns the text of a help topic.
func Topic(name string) (string, bool) {
	b, err := topicFS.ReadFile("topics/" + name + ".txt")
	return string(b), err == nil
}

// Topics are the embedded texts, by name.
func Topics() map[string]string {
	out := map[string]string{}
	for _, t := range topicList {
		if s, ok := Topic(t.Name); ok {
			out[t.Name] = s
		}
	}
	return out
}

func runHelp(c *cli.Ctx, a *cli.Args) int {
	name := a.Str("topic")
	switch {
	case a.Bool("all"):
		c.Printf("%s", cli.FullHelp(cli.Root(c.Prog), []string{c.Prog}))
		return 0
	case name == "advanced":
		c.Printf("%s", cli.AdvancedHelp(cli.Root(c.Prog)))
		return 0
	case name == "":
		c.Printf("%s", cli.ShortHelp(c.Prog))
		return 0
	}
	s, ok := Topic(name)
	if !ok {
		var names []string
		for _, t := range topicList {
			names = append(names, t.Name)
		}
		sort.Strings(names)
		return c.Failf("no help topic %q (topics: %s)", name, strings.Join(names, ", "))
	}
	c.Printf("%s", s)
	return 0
}

type webbsMode struct {
	Webbs   string `json:"webbs_code"`
	Pairing string `json:"pairing_code"`
	Active  bool   `json:"pairing"`
	URL     string `json:"-"` // the provisioning URL (R-CLI-74), from /var/lib/dmz/provision.json
}

// Motd renders the message. configured is whether a gateway.yml exists; wm is nil when webbs mode is off; warn is the R-CLI-61 text ("" for none).
func Motd(configured bool, wm *webbsMode, warn string) string {
	var b strings.Builder
	b.WriteString("dmzd gateway console\n")
	if !configured {
		b.WriteString("  Not configured. Start:      dmzctl installer enable  (asks the network)\n")
		b.WriteString("  From a draft:               dmzctl host adopt --write (dmzctl help bootstrap)\n")
	}
	b.WriteString("  Emergency listener:         dmzctl emergency listen-on (dmzctl help emergency)\n")
	b.WriteString("  Backup, restore, rollback:  dmzctl help dr\n")
	b.WriteString("  All help topics:            dmzctl help\n")
	if wm != nil && wm.URL != "" { // provisioning mode (R-CLI-74): where the browser goes
		b.WriteString("  webbs URL:     " + wm.URL + "\n")
	}
	if wm != nil && wm.Webbs != "" {
		b.WriteString("  webbs code:    " + wm.Webbs + "\n")
	}
	if wm != nil && wm.Active && wm.Pairing != "" { // the login code may be used up while pairing is still on
		b.WriteString("  pairing code:  " + wm.Pairing + "\n")
	}
	if warn != "" {
		head, cmds, split := strings.Cut(warn, ": run ")
		if !split { // keep the commands whole on their own line
			head, cmds = warn, ""
		}
		b.WriteString(wrap("WARNING: "+head, 78, "  ", "    "))
		if cmds != "" {
			b.WriteString("  run " + cmds + "\n")
		}
	}
	return b.String()
}

func wrap(s string, width int, first, next string) string {
	var b strings.Builder
	line := first
	for _, w := range strings.Fields(s) {
		if len(line)+len(w)+1 > width && strings.TrimSpace(line) != "" {
			b.WriteString(strings.TrimRight(line, " ") + "\n")
			line = next
		}
		if strings.TrimSpace(line) != "" {
			line += " "
		}
		line += w
	}
	b.WriteString(line + "\n")
	return b.String()
}

func readWebbs(path string) *webbsMode {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var m webbsMode
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return &m
}

func runMotd(c *cli.Ctx, a *cli.Args) int {
	cfg := configPath(c)
	_, err := os.Stat(cfg)
	st := applied.Check(cfg, c.RP(applied.File))
	m, _ := managed.Read(c.Root())
	wm := readWebbs(c.RP(WebbsModeFile))
	if raw, e := os.ReadFile(c.RP(ProvisionFile)); e == nil && wm != nil {
		var ps struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(raw, &ps) == nil {
			wm.URL = ps.URL
		}
	}
	c.Printf("%s", Motd(err == nil, wm, applied.Wording(st, m != nil)))
	if err == nil {
		c.Printf("%s", haBlock(c)) // R-CLI-97: a shared-WAN pair's role, failover and emergency commands
	}
	if st, _ := holdflag.Read(c.RP(paths.HAHeldFile)); st.On { // R-HA-59: the persistent hold, also before a pair exists
		c.Printf("%s", wrap("HELD: this node brings up no shared address (VIPs, shared WAN), across reboots: run "+holdflag.Command+" to release it", 78, "  ", "    "))
	}
	return 0 // a login never fails (R-CLI-61)
}

// configPath is the configuration of this box: /etc/dmz/dmzd.yml when node.yml lies beside it (R-CFG-58), else gateway.yml.
func configPath(c *cli.Ctx) string {
	p := c.RP(paths.Config)
	if _, err := os.Stat(filepath.Join(filepath.Dir(p), config.NodeFile)); err == nil {
		return filepath.Join(filepath.Dir(p), config.MainFile)
	}
	return p
}
