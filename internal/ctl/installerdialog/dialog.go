// SPDX-License-Identifier: GPL-2.0-only

// Package installerdialog is the text dialog of the `installer` account (R-WEB-60): it asks for what step 1 of the web bootstrap asks for (device
// style, the NIC of each role with its MAC, addresses, VLANs and bonds, host name, DHCP range, the HA link of a pair), builds the bootstrap
// document with the same draft builder the page uses (internal/webbs), validates it with the core validator, shows it, writes it and offers
// webbs mode. It is plain text on stdin and stdout, 80 columns, no cursor addressing; `back`, `status` and `quit` work at every prompt. It asks
// for no secret and shows none.
package installerdialog

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

// Spec is the `dialog` subcommand. The installer group of dmzctl registers it.
// init plugs the dialog into the `installer` group: `dmzctl installer dialog`, and the login shell of the installer account (R-SEC-44, R-WEB-60), which
// writes the bootstrap document to the fixed path the sudoers list allows `dmzd-webbs install` to read (installer.InstallerStaged).
func init() {
	installer.AddSub(Spec())
	installer.DialogHook = func(c *cli.Ctx, _ *cli.Args) int {
		return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, []string{"dialog", "--out", installer.InstallerStaged})
	}
}

func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "dialog", Help: "ask for the network setup and write the bootstrap gateway.yml (R-WEB-60)",
		Desc:  "A text dialog for a box that is still bare: device style, the NIC of each role, addresses, VLANs and bonds, host name, DHCP range and, for a pair, the HA link. It builds the same bootstrap document the web page builds, validates it, shows it and writes it to --out. At every prompt: back, status, quit. It never asks for a secret.\n",
		Flags: []*cli.Flag{{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Default: "gateway.yml", Metavar: "FILE", Help: "where the document is written (default ./gateway.yml)"}},
		Run:   run,
	}
}

func run(c *cli.Ctx, a *cli.Args) int {
	nics, err := webbs.ListNICs("/sys/class/net")
	if err != nil {
		return c.Fail(err)
	}
	d := &Dialog{In: bufio.NewReader(c.Stdin), Out: c.Stdout, NICs: nics, Path: a.Str("out"),
		WebbsOn: func() error {
			_, err := c.Exec(0, "sudo", "dmzctl", "webbs", "on")
			return err
		}}
	return d.Run()
}

// Dialog is one run. Everything it touches is a field, so a test drives it with scripted input.
type Dialog struct {
	In      *bufio.Reader
	Out     io.Writer
	NICs    []webbs.NIC
	Path    string       // where the document goes
	WebbsOn func() error // offered at the end; nil: not offered
	ans     map[string]string
}

const width = 78

// Run asks the questions and returns the exit code: 0 written (or finished), 1 quit or input ended.
func (d *Dialog) Run() int {
	d.ans = map[string]string{}
	d.say("dmzd installer: network setup for this box.\nAt every prompt you can type back, status or quit. No password or key is asked for here.\n")
	if len(d.NICs) == 0 {
		d.say("This machine shows no physical network interface; nothing can be configured.")
		return 1
	}
	return d.loop(d.steps())
}

// loop asks every applicable question that has no answer yet; back deletes the answer of the previous one and asks it again.
func (d *Dialog) loop(steps []step) int {
	i := 0
	for i < len(steps) {
		s := steps[i]
		if s.applies != nil && !s.applies(d.ans) {
			delete(d.ans, s.key)
			i++
			continue
		}
		if _, done := d.ans[s.key]; done {
			i++
			continue
		}
		in, ok := d.ask(s)
		if !ok {
			d.say("Input ended. Nothing was written.")
			return 1
		}
		switch strings.ToLower(in) {
		case "quit", "q":
			d.say("Quit. Nothing was written.")
			return 1
		case "status":
			d.status(steps)
			continue
		case "back", "b":
			if !d.back(steps, i) {
				d.say("This is the first question.")
				continue
			}
			for i > 0 {
				i--
				if _, ok := d.ans[steps[i].key]; !ok && (steps[i].applies == nil || steps[i].applies(d.ans)) {
					break
				}
			}
			continue
		}
		if in == "" && s.def != nil {
			in = s.def(d.ans)
		}
		v, err := s.check(d, in)
		if err != nil {
			d.say("  " + err.Error() + " Try again.")
			continue
		}
		d.ans[s.key] = v
		i++
	}
	return d.finish(steps)
}

// back forgets the answer of the last applicable question before index i; false when there is none.
func (d *Dialog) back(steps []step, i int) bool {
	for j := i - 1; j >= 0; j-- {
		if _, ok := d.ans[steps[j].key]; ok {
			delete(d.ans, steps[j].key)
			return true
		}
	}
	return false
}

// finish builds the document with the page's builder, shows it and writes it.
func (d *Dialog) finish(steps []step) int {
	for {
		f := d.form()
		doc, msgs, err := webbs.Draft(f)
		if err != nil {
			d.say("Could not build the document: " + err.Error())
			return 1
		}
		if len(msgs) > 0 {
			d.say("\nThe document is not valid:")
			for _, m := range msgs {
				d.say("  - " + m)
			}
			in, ok := d.prompt("Type back to change an answer, or quit", "back, quit")
			if !ok || strings.EqualFold(in, "quit") || strings.EqualFold(in, "q") {
				d.say("Nothing was written.")
				return 1
			}
			return d.redo(steps)
		}
		d.say("\nThe bootstrap document:\n")
		d.raw(string(doc))
		d.say("")
		in, ok := d.prompt("Write it to "+d.Path+"?", "yes, back, status, quit")
		if !ok {
			d.say("Input ended. Nothing was written.")
			return 1
		}
		switch strings.ToLower(in) {
		case "y", "yes", "":
		case "quit", "q":
			d.say("Quit. Nothing was written.")
			return 1
		case "status":
			d.status(steps)
			continue
		case "back", "b":
			return d.redo(steps)
		default:
			continue
		}
		if _, err := os.Stat(d.Path); err == nil {
			r, ok := d.prompt(d.Path+" exists. Replace it?", "yes, no")
			if !ok || !yes(r) {
				d.say("Not replaced. Give another file with --out.")
				return 1
			}
		}
		if err := os.WriteFile(d.Path, doc, 0o644); err != nil {
			d.say("Could not write: " + err.Error())
			return 1
		}
		d.say("Written: " + d.Path)
		d.note(f)
		if d.WebbsOn != nil {
			if r, ok := d.prompt("Start webbs mode now (dmzctl webbs on) so a browser can finish the setup?", "yes, no"); ok && yes(r) {
				if err := d.WebbsOn(); err != nil {
					d.say("webbs mode did not start: " + err.Error())
					return 1
				}
				d.say("webbs mode is on. The codes are in the console login message (dmzctl motd).")
			}
		}
		return 0
	}
}

// redo forgets the last answer and asks again from there.
func (d *Dialog) redo(steps []step) int {
	d.back(steps, len(steps))
	return d.loop(steps)
}

func yes(s string) bool { s = strings.ToLower(strings.TrimSpace(s)); return s == "y" || s == "yes" }

// note says what the document opens and how to reach the node (R-API-8).
func (d *Dialog) note(f webbs.Form) {
	host := f.LANAddress
	if p, err := netip.ParsePrefix(f.LANAddress); err == nil {
		host = p.Addr().String()
	}
	d.say("\nNote: the document opens the api service on the LAN (tcp 8443). After the document is applied, the API listens on a LAN address of this box, for example: dmzd serve --listen " + host + ":8443")
}

// ---- output

func (d *Dialog) say(s string) {
	for _, para := range strings.Split(s, "\n") {
		if para == "" {
			fmt.Fprintln(d.Out)
			continue
		}
		if len(para) <= width { // keeps the columns of a table
			d.raw(para)
			continue
		}
		indent := ""
		if strings.HasPrefix(para, "  ") {
			indent = "    "
		}
		d.raw(wrap(para, width, indent))
	}
}

func (d *Dialog) raw(s string) {
	s = asciiOnly(s)
	fmt.Fprint(d.Out, s)
	if !strings.HasSuffix(s, "\n") {
		fmt.Fprintln(d.Out)
	}
}

// asciiOnly keeps the output plain text on any console.
func asciiOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || (r >= 32 && r < 127) {
			b.WriteRune(r)
		} else {
			b.WriteRune('?')
		}
	}
	return b.String()
}

func wrap(s string, w int, next string) string {
	var out strings.Builder
	line := ""
	lead := s[:len(s)-len(strings.TrimLeft(s, " "))]
	line = lead
	for _, word := range strings.Fields(s) {
		if len(line)+len(word)+1 > w && strings.TrimSpace(line) != "" {
			out.WriteString(strings.TrimRight(line, " ") + "\n")
			line = next
		}
		if strings.TrimSpace(line) != "" {
			line += " "
		}
		line += word
	}
	out.WriteString(line + "\n")
	return out.String()
}

// prompt prints one visible prompt naming what can be typed, and reads a line.
func (d *Dialog) prompt(text, can string) (string, bool) {
	d.say(text)
	d.say("  You can type: " + can)
	fmt.Fprint(d.Out, "> ")
	line, err := d.In.ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	return strings.TrimSpace(line), true
}

func (d *Dialog) ask(s step) (string, bool) {
	d.say("")
	text := s.text
	can := s.can + ", back, status, quit"
	if s.def != nil {
		if v := s.def(d.ans); v != "" {
			can = "Enter for " + v + ", " + can
		}
	}
	if s.list == "nics" {
		d.listNICs()
	}
	return d.prompt(text, can)
}

func (d *Dialog) listNICs() {
	d.say("Network interfaces of this machine:")
	for i, n := range d.NICs {
		link := "no link"
		if n.Carrier {
			link = "link up"
		}
		d.say(fmt.Sprintf("  %d  %-10s %s  %s", i+1, n.Name, n.MAC, link))
	}
}

func (d *Dialog) status(steps []step) {
	d.say("\nAnswers so far:")
	n := 0
	for _, s := range steps {
		if v, ok := d.ans[s.key]; ok {
			d.say(fmt.Sprintf("  %-14s %s", s.key, v))
			n++
		}
	}
	if n == 0 {
		d.say("  (none yet)")
	}
}

// ---- the questions

type step struct {
	key     string
	text    string
	can     string // what can be typed, for the prompt
	list    string // "nics": the NIC list is shown first
	def     func(a map[string]string) string
	applies func(a map[string]string) bool
	check   func(d *Dialog, in string) (string, error)
}

func pair(a map[string]string) bool { return a["style"] != webbs.Standalone }
func is(key, v string) func(map[string]string) bool {
	return func(a map[string]string) bool { return a[key] == v }
}
func notNone(key string) func(map[string]string) bool {
	return func(a map[string]string) bool { return a[key] != "" && a[key] != "none" }
}

func constant(v string) func(map[string]string) string {
	return func(map[string]string) string { return v }
}

func (d *Dialog) steps() []step {
	cidr := func(_ *Dialog, in string) (string, error) {
		p, err := netip.ParsePrefix(in)
		if err != nil || !p.Addr().Is4() {
			return "", fmt.Errorf("%q is not an IPv4 address with a prefix length, like 10.10.0.1/24.", in)
		}
		return in, nil
	}
	ip4 := func(_ *Dialog, in string) (string, error) {
		a, err := netip.ParseAddr(in)
		if err != nil || !a.Is4() {
			return "", fmt.Errorf("%q is not an IPv4 address.", in)
		}
		return in, nil
	}
	vlan := func(_ *Dialog, in string) (string, error) {
		n, err := strconv.Atoi(in)
		if err != nil || n < 0 || n > 4094 {
			return "", fmt.Errorf("%q is not a VLAN id (0 for none, or 1 to 4094).", in)
		}
		return strconv.Itoa(n), nil
	}
	return []step{
		{key: "style", text: "Device style: 1 standalone, 2 pair with a static virtual IP, 3 pair sharing one WAN address.", can: "1, 2 or 3", def: constant("1"),
			check: func(_ *Dialog, in string) (string, error) {
				switch strings.ToLower(in) {
				case "1", "standalone":
					return webbs.Standalone, nil
				case "2", "vip-ha", "vip":
					return webbs.VIPHA, nil
				case "3", "shared-ha", "shared":
					return webbs.SharedHA, nil
				}
				return "", fmt.Errorf("%q is not 1, 2 or 3.", in)
			}},
		{key: "hostname", text: "Host name of this node.", can: "a name", check: func(_ *Dialog, in string) (string, error) {
			if in == "" || strings.ContainsAny(in, " \t/:") {
				return "", fmt.Errorf("%q is not a host name.", in)
			}
			return in, nil
		}},
		{key: "role", text: "Is this the primary or the secondary node of the pair?", can: "primary or secondary", applies: pair, def: constant("primary"),
			check: func(_ *Dialog, in string) (string, error) {
				in = strings.ToLower(in)
				if in != "primary" && in != "secondary" {
					return "", fmt.Errorf("%q is not primary or secondary.", in)
				}
				return in, nil
			}},
		{key: "wan", text: "Which NIC is the WAN (towards the internet)?", can: "a number, a name or a MAC", list: "nics", check: d.nic(false)},
		{key: "wan2", text: "A second NIC for the WAN makes an active-backup bond. Which one, or none?", can: "none, a number, a name or a MAC", list: "nics", def: constant("none"), check: d.nic(true)},
		{key: "lan", text: "Which NIC is the LAN?", can: "a number, a name or a MAC", list: "nics", check: d.nic(false)},
		{key: "lan2", text: "A second NIC for the LAN makes an active-backup bond. Which one, or none?", can: "none, a number, a name or a MAC", list: "nics", def: constant("none"), check: d.nic(true)},
		{key: "lanvlan", text: "VLAN id of the LAN on its link (0 for an untagged LAN). A VLAN HA link needs one.", can: "0 or 1 to 4094", def: constant("0"), check: vlan},
		{key: "hamode", text: "The HA link between the two nodes: a NIC of its own, or a VLAN on the LAN link?", can: "nic or vlan", applies: pair, def: constant("nic"),
			check: func(_ *Dialog, in string) (string, error) {
				in = strings.ToLower(in)
				if in != "nic" && in != "vlan" {
					return "", fmt.Errorf("%q is not nic or vlan.", in)
				}
				return in, nil
			}},
		{key: "ha", text: "Which NIC carries the HA link?", can: "a number, a name or a MAC", list: "nics", applies: func(a map[string]string) bool { return pair(a) && a["hamode"] == "nic" }, check: d.nic(false)},
		{key: "havlan", text: "VLAN id of the HA link on the LAN link.", can: "1 to 4094", applies: func(a map[string]string) bool { return pair(a) && a["hamode"] == "vlan" },
			check: func(_ *Dialog, in string) (string, error) {
				n, err := strconv.Atoi(in)
				if err != nil || n < 1 || n > 4094 {
					return "", fmt.Errorf("%q is not a VLAN id (1 to 4094).", in)
				}
				if a := strconv.Itoa(n); a == d.ans["lanvlan"] {
					return "", fmt.Errorf("the LAN already uses VLAN %s.", a)
				}
				return strconv.Itoa(n), nil
			}},
		{key: "wanaddr", text: "WAN address of this node (an address with prefix length, or dhcp).", can: "10.0.0.2/29 or dhcp",
			def: func(a map[string]string) string {
				if a["style"] == webbs.SharedHA {
					return "dhcp"
				}
				return ""
			},
			check: func(d *Dialog, in string) (string, error) {
				if strings.EqualFold(in, "dhcp") {
					if d.ans["style"] == webbs.VIPHA {
						return "", fmt.Errorf("a pair with a static virtual IP needs a static WAN address.")
					}
					return "dhcp", nil
				}
				if d.ans["style"] == webbs.SharedHA {
					return "", fmt.Errorf("a pair that shares one WAN address takes it from the ISP: type dhcp.")
				}
				return cidr(d, in)
			}},
		{key: "wangw", text: "WAN gateway (the ISP's router).", can: "an IPv4 address", applies: func(a map[string]string) bool { return a["wanaddr"] != "dhcp" }, check: ip4},
		{key: "wandns", text: "DNS servers for the WAN side, comma separated, or none.", can: "none or 9.9.9.9,149.112.112.112", def: constant("none"), applies: func(a map[string]string) bool { return a["wanaddr"] != "dhcp" },
			check: func(_ *Dialog, in string) (string, error) {
				if strings.EqualFold(in, "none") {
					return "none", nil
				}
				for _, p := range strings.Split(in, ",") {
					if a, err := netip.ParseAddr(strings.TrimSpace(p)); err != nil || !a.Is4() {
						return "", fmt.Errorf("%q is not an IPv4 address.", strings.TrimSpace(p))
					}
				}
				return strings.ReplaceAll(in, " ", ""), nil
			}},
		{key: "lanaddr", text: "LAN address of this node (with prefix length).", can: "10.10.0.1/24", def: constant("10.10.0.1/24"), check: cidr},
		{key: "dhcp", text: "Give out DHCP addresses on the LAN?", can: "yes or no", def: constant("yes"),
			check: func(_ *Dialog, in string) (string, error) {
				in = strings.ToLower(in)
				switch in {
				case "y", "yes":
					return "yes", nil
				case "n", "no":
					return "no", nil
				}
				return "", fmt.Errorf("%q is not yes or no.", in)
			}},
		{key: "dhcpfrom", text: "First DHCP address.", can: "an IPv4 address", applies: is("dhcp", "yes"), def: dhcpDef(100), check: ip4},
		{key: "dhcpto", text: "Last DHCP address.", can: "an IPv4 address", applies: is("dhcp", "yes"), def: dhcpDef(199), check: ip4},
		{key: "vipwan", text: "Shared WAN address of the pair (the virtual IP, with prefix length).", can: "203.0.113.3/29", applies: is("style", webbs.VIPHA), check: cidr},
		{key: "viplan", text: "Shared LAN address of the pair (the gateway the LAN uses, with prefix length).", can: "10.10.0.254/24", applies: pair, check: cidr},
		{key: "peerlan", text: "The other node's own LAN address.", can: "an IPv4 address", applies: is("style", webbs.SharedHA), check: ip4},
		{key: "haaddr", text: "This node's address on the HA link (with prefix length).", can: "192.168.255.1/30", applies: pair,
			def: func(a map[string]string) string {
				if a["role"] == "secondary" {
					return "192.168.255.2/30"
				}
				return "192.168.255.1/30"
			}, check: cidr},
		{key: "hapeer", text: "The other node's address on the HA link.", can: "an IPv4 address", applies: pair,
			def: func(a map[string]string) string {
				if a["role"] == "secondary" {
					return "192.168.255.1"
				}
				return "192.168.255.2"
			}, check: ip4},
		{key: "vrid", text: "VRRP id of the pair (the same on both nodes).", can: "1 to 255", applies: pair, def: constant("10"),
			check: func(_ *Dialog, in string) (string, error) {
				n, err := strconv.Atoi(in)
				if err != nil || n < 1 || n > 255 {
					return "", fmt.Errorf("%q is not 1 to 255.", in)
				}
				return strconv.Itoa(n), nil
			}},
		{key: "api", text: "Open the api service on the LAN, so the box can be managed from a workstation?", can: "yes or no", def: constant("yes"),
			check: func(_ *Dialog, in string) (string, error) {
				switch strings.ToLower(in) {
				case "y", "yes":
					return "yes", nil
				case "n", "no":
					return "no", nil
				}
				return "", fmt.Errorf("%q is not yes or no.", in)
			}},
	}
}

// dhcpDef proposes a host number in the LAN network when it is a /24.
func dhcpDef(host int) func(map[string]string) string {
	return func(a map[string]string) string {
		p, err := netip.ParsePrefix(a["lanaddr"])
		if err != nil || p.Bits() != 24 {
			return ""
		}
		b := p.Masked().Addr().As4()
		b[3] = byte(host)
		return netip.AddrFrom4(b).String()
	}
}

// nic resolves a number from the list, a name or a MAC to a NIC of this machine, and refuses one that another role has.
func (d *Dialog) nic(optional bool) func(*Dialog, string) (string, error) {
	return func(_ *Dialog, in string) (string, error) {
		if optional && strings.EqualFold(in, "none") {
			return "none", nil
		}
		var found *webbs.NIC
		if n, err := strconv.Atoi(in); err == nil && n >= 1 && n <= len(d.NICs) {
			found = &d.NICs[n-1]
		}
		for i := range d.NICs {
			if strings.EqualFold(d.NICs[i].Name, in) || strings.EqualFold(d.NICs[i].MAC, in) {
				found = &d.NICs[i]
			}
		}
		if found == nil {
			return "", fmt.Errorf("%q is not a number from the list, a name or a MAC of this machine.", in)
		}
		for _, k := range []string{"wan", "wan2", "lan", "lan2", "ha"} {
			if d.ans[k] == found.MAC {
				return "", fmt.Errorf("%s is already the %s NIC.", found.Name, k)
			}
		}
		return found.MAC, nil
	}
}

// form is the page's Form filled from the answers.
func (d *Dialog) form() webbs.Form {
	a := d.ans
	f := webbs.Form{Topology: a["style"], Hostname: a["hostname"], WANName: "wan0", LANName: "lan0", WANMAC: a["wan"], LANMAC: a["lan"],
		WANAddress: a["wanaddr"], WANGateway: a["wangw"], LANAddress: a["lanaddr"], LANDNS: true, API: a["api"] == "yes"}
	if a["wan2"] != "none" {
		f.WANMAC2 = a["wan2"]
	}
	if a["lan2"] != "none" {
		f.LANMAC2 = a["lan2"]
	}
	f.LANVLAN, _ = strconv.Atoi(a["lanvlan"])
	if v := a["wandns"]; v != "" && v != "none" {
		f.WANDNS = strings.Split(v, ",")
	}
	if a["dhcp"] == "yes" {
		f.DHCP, f.DHCPFrom, f.DHCPTo = true, a["dhcpfrom"], a["dhcpto"]
	}
	if pair(a) {
		f.Role, f.HAMAC, f.HAName, f.HAAddr, f.HAPeer = a["role"], a["ha"], "ha0", a["haaddr"], a["hapeer"]
		f.HAVLAN, _ = strconv.Atoi(a["havlan"])
		f.VIPWAN, f.VIPLAN, f.PeerLAN = a["vipwan"], a["viplan"], a["peerlan"]
		f.VRID, _ = strconv.Atoi(a["vrid"])
	}
	return f
}
