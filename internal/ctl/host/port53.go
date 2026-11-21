// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-CLI-67: port 53 preflight. With dns enabled, dnsdist must be able to bind port 53. systemd-resolved's stub is freed by the apply (R-APPLY-39, R-APPLY-40);
// any other listener is a hard stop that is found here, before the takeover changes anything, and not at the apply (after NetworkManager is off).

// Listener is one socket listening on port 53, from `ss -H -lunpt 'sport = :53'`. Proc is empty when ss could not show the owner (not root).
type Listener struct {
	Proc string
	Pid  int
	Addr string // the local address without the port, the interface suffix (%lo) and brackets
}

var (
	ssUsers  = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)
	dnsSS    = []string{"ss", "-H", "-lunpt", "sport = :53"}
	resolved = "systemd-resolve" // ss shows the first 15 characters of the process name
)

// ParseListeners reads the output of `ss -H -lunpt`: lines without a local address on port 53 are ignored; a tcp and a udp socket of one process are one listener.
func ParseListeners(out string) []Listener { return ParseListenersOn(out, 53) }

// ParseListenersOn is ParseListeners for any port.
func ParseListenersOn(out string, port int) []Listener {
	ssLocal := regexp.MustCompile(`^(\S+):` + strconv.Itoa(port) + `$`)
	var ls []Listener
	seen := map[string]bool{}
	for _, ln := range strings.Split(out, "\n") {
		var addr string
		for _, f := range strings.Fields(ln) {
			if m := ssLocal.FindStringSubmatch(f); m != nil {
				addr = m[1]
				break
			}
		}
		if addr == "" {
			continue
		}
		addr, _, _ = strings.Cut(addr, "%")
		addr = strings.Trim(addr, "[]")
		l := Listener{Addr: addr}
		if u := ssUsers.FindStringSubmatch(ln); u != nil {
			l.Proc = u[1]
			l.Pid, _ = strconv.Atoi(u[2])
		}
		k := fmt.Sprintf("%s|%d|%s", l.Proc, l.Pid, l.Addr)
		if !seen[k] {
			seen[k] = true
			ls = append(ls, l)
		}
	}
	return ls
}

func isStub(l Listener) bool {
	return l.Proc == resolved && (l.Addr == "127.0.0.53" || l.Addr == "127.0.0.54")
}

// ClassifyPort53 is R-CLI-67: ok (nothing, only dnsdist, or only the resolved stub), info (an owner ss could not name) or FIX (anything else). Served says
// that dnsdist holds the port and nobody else does (the post-apply check).
func ClassifyPort53(ls []Listener, unitOf func(pid int) string) (level, detail string, served bool) {
	var foreign []string
	firstName, firstUnit := "", ""
	protected := false
	dd, stub, unknown := false, false, false
	for _, l := range ls {
		switch {
		case l.Proc == "dnsdist":
			dd = true
		case isStub(l):
			stub = true
		case l.Proc == "":
			unknown = true
		default:
			if firstName == "" {
				firstName = l.Proc
				if unitOf != nil {
					firstUnit = unitOf(l.Pid)
				}
			}
			protected = protected || ProtectedProc(l.Proc)
			foreign = append(foreign, fmt.Sprintf("%s (pid %d) on %s:53", l.Proc, l.Pid, l.Addr))
		}
	}
	switch {
	case len(foreign) > 0:
		who := strings.Join(foreign, ", ")
		if protected {
			return "FIX", "port 53 is held by " + who + ", which the takeover never stops: dnsdist cannot bind it", false
		}
		if firstUnit != "" {
			who += " in " + firstUnit
		}
		return "warn", "port 53 is held by " + who + ": the takeover will stop it and disable it (dnsdist needs the port; --keep UNIT exempts it, then the takeover refuses)", false
	case unknown:
		return "info", "port 53 is in use by a process ss cannot name: run with sudo to check it (dnsdist needs the port when dns is on)", false
	case dd:
		return "ok", "dnsdist already serves it", true
	case stub:
		return "ok", "systemd-resolved's stub holds it: the apply frees it (R-APPLY-39) and then stops resolved (R-APPLY-40)", false
	}
	return "ok", "free", false
}

// dnsEnabled is whether any LAN zone of the config at path has dns on; known is false when the config cannot be read or is invalid.
func dnsEnabled(path string) (on, known bool) {
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return false, false
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		return false, false
	}
	for _, l := range m.Lans {
		if l.Dns.Enabled {
			return true, true
		}
	}
	return false, true
}

func listeners(c *cli.Ctx) []Listener {
	return ParseListeners(strings.TrimSpace(c.ExecRaw(10*time.Second, applyCmd(dnsSS...)).Stdout))
}

// port53Row is the `host check` row (R-CLI-67); with dns off, or an unreadable config, it stays the info row.
func port53Row(c *cli.Ctx, path string) Row {
	ls := listeners(c)
	on, known := dnsEnabled(path)
	if !on {
		note := ""
		if !known {
			note = " (the dns check was skipped: the config is unreadable or invalid)"
		}
		if len(ls) == 0 {
			return Row{"ok", "port 53", "free" + note}
		}
		return Row{"info", "port 53", "in use (" + ls[0].String() + "): the apply frees it from systemd-resolved when DNS is on (R-APPLY-39)" + note}
	}
	level, detail, _ := ClassifyPort53(ls, func(pid int) string { return UnitOfPid(c, pid) })
	return Row{level, "port 53", detail}
}

func (l Listener) String() string {
	if l.Proc == "" {
		return l.Addr + ":53"
	}
	return fmt.Sprintf("%s pid %d on %s:53", l.Proc, l.Pid, l.Addr)
}

// dnsRetryWait is the pause between the post-apply checks of port 53 (dnsdist needs a moment to bind); tests set it to zero.
var dnsRetryWait = time.Second

// stepDNS is the last step of the takeover (R-CLI-67): with dns on, port 53 must be served by dnsdist (up to 5 looks, 1 s apart). It names itself in failed.
func stepDNS(c *cli.Ctx, path string, failed *string) bool {
	if on, _ := dnsEnabled(path); !on {
		return true
	}
	var level, detail string
	var served bool
	for i := 0; i < 5; i++ {
		if i > 0 {
			time.Sleep(dnsRetryWait)
		}
		if level, detail, served = ClassifyPort53(listeners(c), nil); served {
			break
		}
	}
	if !served {
		*failed = "DNS on port 53"
		if level == "ok" {
			detail = "dnsdist does not hold port 53 after the apply (" + detail + ")"
		}
		fmt.Fprintf(c.Stderr, "DNS on port 53 failed: %s\n", detail)
		return false
	}
	if unit(c, "is-active", "systemd-resolved.service") == "active" {
		c.Printf("note: systemd-resolved is still running (dnsdist serves port 53; resolved no longer answers on the stub). `systemctl disable --now systemd-resolved.service` removes it; dmzctl doctor checks /etc/resolv.conf\n")
	}
	return true
}

// ResolvConfIsStub is whether /etc/resolv.conf (under root) is a symlink into /run/systemd/resolve, the stub of systemd-resolved.
func ResolvConfIsStub(root string) bool {
	t, err := os.Readlink(strings.TrimRight(root, "/") + "/etc/resolv.conf")
	return err == nil && strings.Contains(t, "/run/systemd/resolve")
}
