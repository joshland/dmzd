// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnexplain"
)

// execProcess replaces the process (vpn ns shell|exec, R-CLI-28); tests replace it.
var execProcess = func(argv []string) error {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, os.Environ())
}

// WgPeer is a peer of `wg show <if> dump` (R-CLI-12).
type WgPeer struct {
	PublicKey, Endpoint string // Endpoint "" for (none)
	Handshake, Rx, Tx   int64
}

func num(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// ParseWgDump reads `wg show <if> dump` (R-CLI-12): line 1 is the interface, each further line with at least 8 fields a peer.
func ParseWgDump(text string) (iface map[string]string, peers []WgPeer) {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	iface = map[string]string{}
	if len(lines) == 0 {
		return
	}
	f := strings.Split(lines[0], "\t")
	if len(f) > 1 {
		iface["public_key"] = f[1]
	}
	if len(f) > 2 {
		iface["listen_port"] = f[2]
	}
	for _, l := range lines[1:] {
		f := strings.Split(l, "\t")
		if len(f) < 8 {
			continue
		}
		ep := f[2]
		if ep == "(none)" {
			ep = ""
		}
		peers = append(peers, WgPeer{PublicKey: f[0], Endpoint: ep, Handshake: num(f[4]), Rx: num(f[5]), Tx: num(f[6])})
	}
	return
}

// run runs a tool; ok is false for a tool that failed or is missing.
func run(c *cli.Ctx, argv ...string) (apply.Result, bool) {
	r := c.ExecRaw(0, apply.Cmd{Argv: argv})
	return apply.Result{Stdout: r.Stdout, Stderr: r.Stderr, Code: r.Code}, r.Err == nil
}

// R-CLI-28 `vpn status`.
func runStatus(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		now := c.Now().Unix()
		rows := [][]string{{"NS", "TUNNEL", "PEER", "ENDPOINT", "HANDSHAKE", "RX", "TX", "ADDRESS"}}
		for _, ns := range m.Namespaces {
			if a.Str("ns") != "" && ns.Name != a.Str("ns") {
				continue
			}
			for _, t := range ns.Tunnels {
				r, ok := run(c, "ip", "netns", "exec", ns.Name, "wg", "show", t.Name, "dump")
				if !ok {
					rows = append(rows, []string{ns.Name, t.Name, "(not running)", "", "", "", "", ""})
					continue
				}
				_, live := ParseWgDump(r.Stdout)
				byKey := map[string]WgPeer{}
				for _, p := range live {
					byKey[p.PublicKey] = p
				}
				if len(t.Peers) == 0 {
					rows = append(rows, []string{ns.Name, t.Name, "(no peers yet)", "-", "-", "-", "-", t.Addr.String()})
				}
				for _, peer := range t.Peers {
					lp := byKey[peer.PublicKey]
					flagText := ""
					if vpnexplain.Marker(t, peer) {
						flagText = " [INTERNET]"
					}
					ep := lp.Endpoint
					if ep == "" && peer.Endpoint != nil {
						ep = *peer.Endpoint
					}
					if ep == "" {
						ep = "-"
					}
					hs := "never"
					if lp.Handshake != 0 {
						hs = cli.HumanAge(now-lp.Handshake) + " ago"
					}
					addr := ""
					if peer.IP != nil {
						addr = peer.IP.String()
					} else {
						var ps []string
						for _, p := range peer.Prefixes {
							ps = append(ps, p.String())
						}
						addr = strings.Join(ps, ",")
					}
					rows = append(rows, []string{ns.Name, t.Name, peer.Name + flagText, ep, hs, cli.HumanBytes(lp.Rx), cli.HumanBytes(lp.Tx), addr})
				}
			}
		}
		if len(rows) == 1 && len(m.IPsecTunnels()) == 0 {
			c.Println("no VPN tunnels configured")
			return 0
		}
		if len(rows) > 1 {
			c.Printf("%s", cli.Table(rows))
		}
		printIPsec(c, m, a.Str("ns")) // R-IPSEC-16
		return 0
	})
}

func unknownNS(c *cli.Ctx, m *model.Model, name string) (*model.Namespace, int) {
	if ns := m.Namespace(name); ns != nil {
		return ns, 0
	}
	return nil, c.Failf("unknown namespace '%s' (have: %s)", name, names(m))
}

// R-CLI-28 `vpn ns list`.
func runNsList(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		active := map[string]bool{}
		if r, ok := run(c, "ip", "netns", "list"); ok {
			for _, l := range strings.Split(r.Stdout, "\n") {
				if f := strings.Fields(l); len(f) > 0 {
					active[f[0]] = true
				}
			}
		}
		rows := [][]string{{"NAMESPACE", "KIND", "VETH", "TRANSIT", "TUNNELS", "STATE"}}
		for _, n := range m.Namespaces {
			kind, state := "shared", "down"
			if n.Isolated {
				kind = "isolated"
			}
			if active[n.Name] {
				state = "up"
			}
			var ts []string
			for _, t := range n.Tunnels {
				ts = append(ts, t.Name)
			}
			tl := strings.Join(ts, ",")
			if tl == "" {
				tl = "-"
			}
			rows = append(rows, []string{n.Name, kind, n.VethHost(), n.Transit.Masked().String(), tl, state})
		}
		if len(rows) == 1 {
			c.Println("no VPN namespaces configured")
			return 0
		}
		c.Printf("%s", cli.Table(rows))
		return 0
	})
}

func replaceProcess(c *cli.Ctx, argv []string) int {
	if err := execProcess(argv); err != nil {
		var ee *exec.Error
		if errors.As(err, &ee) {
			return c.Failf("%s: command not found (is the package installed?)", argv[0])
		}
		return c.Fail(err)
	}
	return 0
}

// R-CLI-28 `vpn ns shell`.
func runNsShell(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		ns, rc := unknownNS(c, m, a.Str("ns"))
		if ns == nil {
			return rc
		}
		sh := c.Env("SHELL")
		if sh == "" {
			sh = "/bin/sh"
		}
		return replaceProcess(c, []string{"ip", "netns", "exec", ns.Name, sh})
	})
}

// R-CLI-28 `vpn ns exec`.
func runNsExec(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		ns, rc := unknownNS(c, m, a.Str("ns"))
		if ns == nil {
			return rc
		}
		cmd := a.List("command")
		if len(cmd) > 0 && cmd[0] == "--" {
			cmd = cmd[1:]
		}
		if len(cmd) == 0 {
			return c.Failf("no command given (dmzctl vpn ns exec NS -- CMD ...)")
		}
		return replaceProcess(c, append([]string{"ip", "netns", "exec", ns.Name}, cmd...))
	})
}

// passthrough runs a command and passes its output and status on (R-CLI-3 "other": the tool's status).
func passthrough(c *cli.Ctx, argv ...string) int {
	r := c.ExecRaw(time.Hour, apply.Cmd{Argv: argv})
	c.Printf("%s", r.Stdout)
	if r.Stderr != "" {
		_, _ = c.Stderr.Write([]byte(r.Stderr))
	}
	if r.Err != nil {
		if _, isExit := r.Err.(*cli.ExitError); !isExit {
			return c.Fail(r.Err)
		}
	}
	return r.Code
}

// R-CLI-28 `vpn ping`.
func runPing(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		if ns, rc := unknownNS(c, m, a.Str("ns")); ns == nil {
			return rc
		}
		// R-SEC-28: a user-supplied host follows --
		return passthrough(c, "ip", "netns", "exec", a.Str("ns"), "ping", "-c", strconv.Itoa(a.Int("count")), "--", a.Str("host"))
	})
}

// R-CLI-28 `vpn trace`.
func runTrace(c *cli.Ctx, a *cli.Args) int {
	return withModel(c, a, func(m *model.Model) int {
		if ns, rc := unknownNS(c, m, a.Str("ns")); ns == nil {
			return rc
		}
		for _, tool := range []string{"traceroute", "tracepath"} {
			if _, ok := run(c, "which", tool); ok {
				return passthrough(c, "ip", "netns", "exec", a.Str("ns"), tool, "-n", "--", a.Str("host"))
			}
		}
		return c.Failf("neither traceroute nor tracepath is installed")
	})
}
