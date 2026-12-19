// SPDX-License-Identifier: GPL-2.0-only

// Package status is `dmzctl status` (R-CLI-18): one screen of links, services, traffic and VPN, with or without a usable config.
package status

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/conn"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func init() {
	cli.Register(&cli.Spec{Name: "status", Root: cli.RootPartial, Help: "one-screen overview of links, services, HA, VPN", Run: Run, Subs: []*cli.Spec{lldpSpec(), uplinksSpec()}})
}

// Recent is how old a WireGuard handshake may be for the peer to count as connected (R-CLI-12).
const Recent = 180

// LoadModel reads and validates the config and resolves the model. The errors read as the formula's: `cannot read <path>: <strerror>`,
// `<path>: invalid YAML: <error>`, and `<path> is invalid:` followed by `\n  - <error>` lines.
func LoadModel(path string) (*model.Model, error) {
	b, err := config.ReadFile(path)
	if err != nil {
		var pe *fs.PathError
		msg := err.Error()
		if errors.As(err, &pe) {
			msg = pe.Err.Error()
		}
		if msg != "" {
			msg = strings.ToUpper(msg[:1]) + msg[1:]
		}
		return nil, cli.Errorf("cannot read %s: %s", path, msg)
	}
	doc, err := config.Parse(b)
	if err != nil {
		return nil, cli.Errorf("%s: invalid YAML: %v", path, err)
	}
	if doc == nil {
		doc = config.NewMap()
	}
	m, err := model.Resolve(doc)
	if err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			return nil, cli.Errorf("%s is invalid:\n  - %s", path, strings.Join(ce.Errors, "\n  - "))
		}
		return nil, err
	}
	return m, nil
}

// WgPeer is a peer of `wg show all dump`.
type WgPeer struct {
	PublicKey, Endpoint, AllowedIPs string // Endpoint "" for (none)
	Handshake, Rx, Tx               int64
}

// WgIface is an interface of `wg show all dump`.
type WgIface struct {
	PublicKey, ListenPort string
	Peers                 []WgPeer
}

func digitsOr0(s string) int64 {
	if s == "" {
		return 0
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// ParseWgDump reads `wg show all dump` (R-CLI-12): 5 fields start an interface, 9 fields are a peer of an interface already seen.
func ParseWgDump(text string) map[string]*WgIface {
	out := map[string]*WgIface{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(f) == 5:
			out[f[0]] = &WgIface{PublicKey: f[2], ListenPort: f[3]}
		case len(f) == 9 && out[f[0]] != nil:
			ep := f[3]
			if ep == "(none)" {
				ep = ""
			}
			out[f[0]].Peers = append(out[f[0]].Peers, WgPeer{PublicKey: f[1], Endpoint: ep, AllowedIPs: f[4], Handshake: digitsOr0(f[5]), Rx: digitsOr0(f[6]), Tx: digitsOr0(f[7])})
		}
	}
	return out
}

// Unit is a service the config expects.
type Unit struct{ Label, Name string }

// ConfiguredUnits lists, in order, what this config expects to run (R-CLI-18).
// R-LOG-10: the status commands read state, not logs
func ConfiguredUnits(m *model.Model) []Unit {
	units := []Unit{{"networkd", "systemd-networkd.service"}, {"nftables", "nftables.service"}}
	if m == nil {
		return units
	}
	if len(m.DhcpLans()) > 0 {
		units = append(units, Unit{"dhcp", distro.Of(m.Distro).Unit("kea-dhcp4.service")}) // R-APPLY-3: kea-dhcp4-server.service on Debian
	}
	for _, l := range m.Lans {
		if l.Dns.Enabled {
			units = append(units, Unit{"dns", "dnsdist.service"})
			if !distro.Of(m.Distro).DnsForwardOnly { // R-DNS-31: no Knot Resolver on this family
				units = append(units, Unit{"dns", "knot-resolver.service"})
			}
			break
		}
	}
	if m.Time != nil { // R-TIME-3: schema 2 documents run chrony
		units = append(units, Unit{"time", distro.Of(m.Distro).Unit("chronyd.service")})
	}
	if m.Ha != nil {
		ka := "keepalived.service"
		if m.SplitLive() { // R-SPLIT-11: the guard elects; keepalived does not run
			ka = "dmz-ha-guard.service"
		}
		units = append(units, Unit{"ha", ka}, Unit{"ha", "conntrackd.service"})
	}
	if m.Bird != nil {
		units = append(units, Unit{"bird", "bird.service"})
	}
	for _, ns := range m.Namespaces {
		units = append(units, Unit{"vpn", ns.Unit()})
	}
	return units
}

// ---- ip -j addr

type ipAddr struct {
	Family    string `json:"family"`
	Local     string `json:"local"`
	Prefixlen int    `json:"prefixlen"`
}

type ipLink struct {
	Ifname    *string  `json:"ifname"`
	Operstate *string  `json:"operstate"`
	AddrInfo  []ipAddr `json:"addr_info"`
}

func (l *ipLink) name() string {
	if l.Ifname == nil {
		return "?"
	}
	return *l.Ifname
}

func (l *ipLink) state() string {
	if l.Operstate == nil {
		return "?"
	}
	return *l.Operstate
}

// ipLinks is `ip -j addr`; empty when ip cannot be used.
func ipLinks(c *cli.Ctx) []ipLink {
	r, err := runTool(c, "ip", "-j", "addr")
	if err != nil || r.Code != 0 {
		return nil
	}
	var links []ipLink
	if json.Unmarshal([]byte(r.Stdout), &links) != nil {
		return nil
	}
	return links
}

func links(m *model.Model, all []ipLink) []ipLink {
	if m == nil {
		var out []ipLink
		for _, l := range all {
			if l.name() != "lo" {
				out = append(out, l)
			}
		}
		return out
	}
	by := map[string]*ipLink{}
	for i := range all {
		by[all[i].name()] = &all[i]
	}
	names := []string{m.Wan.Name}
	for _, l := range m.Lans {
		names = append(names, l.Name)
	}
	if m.Ha != nil {
		names = append(names, m.Ha.Link.Name)
	}
	for _, ns := range m.Namespaces {
		names = append(names, ns.VethHost())
	}
	var out []ipLink
	for _, n := range names {
		if l := by[n]; l != nil {
			out = append(out, *l)
		} else {
			n, st := n, "MISSING"
			out = append(out, ipLink{Ifname: &n, Operstate: &st})
		}
	}
	return out
}

// ---- HA

type vip struct{ Label, Addr, Dev string }

func readTrim(c *cli.Ctx, path string) (string, bool) {
	b, err := os.ReadFile(c.RP(path))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// haSummary is the node's role, state, maintenance flag and shared addresses (R-CLI-18).
func haSummary(c *cli.Ctx, m *model.Model, all []ipLink) (state string, maint bool, vips []vip) {
	local := map[string]string{}
	for _, l := range all {
		for _, a := range l.AddrInfo {
			if a.Family == "inet" && a.Local != "" {
				local[a.Local] = l.name()
			}
		}
	}
	add := func(label string, i model.Iface) { vips = append(vips, vip{label, i.String(), local[i.Addr.String()]}) }
	add("lan", m.Ha.VipLan)
	if m.Ha.VipWan != nil {
		add("wan", *m.Ha.VipWan)
	}
	for _, v := range m.Ha.VipSecondary {
		add("secondary", v)
	}
	if s, _ := readTrim(c, paths.HAStateFile); s != "" {
		state = strings.ToUpper(s)
	} else {
		state = "MASTER"
		for _, v := range vips {
			if v.Dev == "" {
				state = "BACKUP"
			}
		}
		if len(vips) == 0 {
			state = "BACKUP"
		}
	}
	s, ok := readTrim(c, paths.HAMaintFile)
	maint = ok && s != "" && s != "0"
	return
}

// ---- Kea

// needsRootError is a read refused for want of root (R-CLI-89): status says "needs root" for it, never "not reachable".
type needsRootError struct{ error }

// ActiveLeases counts the active leases the Kea control socket reports (R-CLI-10).
func ActiveLeases(c *cli.Ctx) (int, error) {
	path := c.RP(paths.KeaSocket)
	sock, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return 0, cli.Errorf("Kea control socket %s not found (is kea-dhcp4 running?)", path)
		case errors.Is(err, fs.ErrPermission):
			return 0, needsRootError{cli.Errorf("no permission on %s (run as root)", path)}
		}
		return 0, cli.Errorf("Kea control socket %s: %v", path, err)
	}
	defer sock.Close()
	req, _ := json.Marshal(map[string]any{"command": "lease4-get-all", "service": []string{"dhcp4"}})
	if _, err := sock.Write(req); err != nil {
		return 0, cli.Errorf("Kea control socket %s: %v", path, err)
	}
	var buf []byte
	var resp any
	for resp == nil {
		_ = sock.SetReadDeadline(time.Now().Add(5 * time.Second))
		chunk := make([]byte, 65536)
		n, err := sock.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if n > 0 && json.Unmarshal(buf, &resp) == nil && resp != nil {
			break
		}
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, io.EOF) {
				return 0, cli.Errorf("Kea control socket %s: %v", path, err)
			}
			break
		}
	}
	if resp == nil {
		return 0, cli.Errorf("Kea returned an empty or unreadable response")
	}
	if l, ok := resp.([]any); ok { // via kea-ctrl-agent: the first element
		resp = map[string]any{}
		if len(l) > 0 {
			resp = l[0]
		}
	}
	obj, _ := resp.(map[string]any)
	result := 1.0
	if v, ok := obj["result"].(float64); ok {
		result = v
	}
	switch result {
	case 3:
		return 0, nil
	case 0:
	default:
		text, ok := obj["text"].(string)
		if !ok {
			text = "error"
		}
		return 0, cli.Errorf("Kea lease4-get-all: %s", text)
	}
	args, _ := obj["arguments"].(map[string]any)
	leases, _ := args["leases"].([]any)
	now := c.Now().Unix()
	active := 0
	for _, x := range leases {
		l, _ := x.(map[string]any)
		st := int64(jnum(l["state"]))
		if st == 1 || st == 2 || int64(jnum(l["cltt"]))+int64(jnum(l["valid-lft"])) <= now {
			continue
		}
		active++
	}
	return active, nil
}

func jnum(v any) float64 { f, _ := v.(float64); return f }

// ---- the command

func pad(s string, w int) string {
	if n := utf8.RuneCountInString(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

func unitStates(c *cli.Ctx, units []Unit) []string {
	states := make([]string, len(units))
	for i := range states {
		states[i] = "unknown"
	}
	if len(units) == 0 {
		return states
	}
	argv := []string{"systemctl", "is-active"}
	for _, u := range units {
		argv = append(argv, u.Name)
	}
	r, err := runTool(c, argv...)
	if err != nil {
		return states
	}
	for i, w := range strings.Fields(r.Stdout) {
		if i < len(states) {
			states[i] = w
		}
	}
	return states
}

func oneshotOK(c *cli.Ctx, unit string) bool {
	r, err := runTool(c, "systemctl", "show", unit, "-p", "Result", "-p", "ExecMainStatus")
	if err != nil || r.Code != 0 {
		return false
	}
	props := map[string]string{}
	for _, l := range strings.Split(r.Stdout, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			props[k] = v
		}
	}
	return props["Result"] == "success" && props["ExecMainStatus"] == "0"
}

// missing lists the tools this run could not use, with the reason, in first-seen order (Q-CLI-10).
var missing []string

// runTool runs a tool; one that cannot be run (not installed, timed out) is noted for the `! <tool> not available` line.
func runTool(c *cli.Ctx, argv ...string) (cli.Result, error) {
	r, err := conn.RunTool(c, 0, argv...)
	if err != nil {
		var ee *cli.ExitError
		if !errors.As(err, &ee) { // a non-zero exit is an answer, not a missing tool
			reason := strings.TrimPrefix(err.Error(), argv[0]+": ")
			line := fmt.Sprintf("! %s not available: %s", argv[0], reason)
			for _, m := range missing {
				if m == line {
					return r, err
				}
			}
			missing = append(missing, line)
		}
	}
	return r, err
}

// Run is `dmzctl status`: always exit 0 (R-CLI-18). A tool that cannot be run leaves its part of the screen empty or `unknown`, and a
// `! <tool> not available: <reason>` line at the top says which (Q-CLI-10).
func Run(c *cli.Ctx, a *cli.Args) int {
	missing = nil
	saved := c.Stdout
	var buf bytes.Buffer
	c.Stdout = &buf
	code := run(c, a)
	c.Stdout = saved
	if len(missing) > 0 {
		for _, l := range missing {
			c.Println(l)
		}
		c.Println()
	}
	_, _ = io.Copy(saved, &buf)
	return code
}

func run(c *cli.Ctx, a *cli.Args) int {
	m, err := LoadModel(c.ConfigPath(a))
	if err == nil {
		distro.Attach(m, c.RP) // R-APPLY-3: the units are the family's (Debian: kea-dhcp4-server.service, no Knot)
	}
	if err != nil {
		first, _, _ := strings.Cut(err.Error(), "\n")
		c.Printf("! config problem: %s\n", first)
		c.Println("  (showing what can be seen without it; run `dmzctl validate`)")
		c.Println()
		m = nil
	}
	all := ipLinks(c)
	head := "(unknown host)"
	var haState string
	var vips []vip
	if m != nil {
		head = m.Hostname
		if m.Ha != nil {
			var maint bool
			haState, maint, vips = haSummary(c, m, all)
			head += fmt.Sprintf("   HA %s / %s", m.Ha.Role, haState)
			if maint {
				head += "  MAINTENANCE"
			}
		}
	}
	c.Println(head + "\n")
	if m != nil && m.WanLLDPAdvertise() { // R-LINK-14, R-LINK-16: persistent, never silent (AL-LINK-1)
		c.Printf("! warning: this box sends LLDP on the WAN %s and names itself to the upstream device (AL-LINK-1); set wan.lldp.advertise to false to stop\n\n", m.Wan.Name)
	}

	c.Println("Links")
	for _, l := range links(m, all) {
		var addrs []string
		for _, ad := range l.AddrInfo {
			if ad.Family == "inet" {
				addrs = append(addrs, fmt.Sprintf("%s/%d", ad.Local, ad.Prefixlen))
			}
		}
		s := strings.Join(addrs, ", ")
		if s == "" {
			s = "-"
		}
		c.Printf("  %s %s %s\n", pad(l.name(), 10), pad(l.state(), 8), s)
	}
	if m != nil && m.Ha != nil {
		var held []string
		for _, v := range vips {
			if v.Dev != "" {
				held = append(held, v.Addr+" on "+v.Dev)
			}
		}
		s := "none"
		if len(held) > 0 {
			s = strings.Join(held, ", ")
		}
		c.Printf("  shared addresses held here: %s\n", s)
	}

	c.Println("\nServices")
	units := ConfiguredUnits(m)
	for i, st := range unitStates(c, units) {
		u := units[i].Name
		if st == "inactive" && u == "nftables.service" && oneshotOK(c, u) {
			c.Printf("  %s active (oneshot, last run ok)\n", pad(u, 32))
			continue
		}
		mark := ""
		if st != "active" {
			mark = "   <--"
		}
		c.Printf("  %s %s%s\n", pad(u, 32), st, mark)
	}

	c.Println("\nTraffic")
	if count, mx, ok := conn.Usage(c); !ok {
		c.Println("  conntrack   n/a")
	} else {
		c.Println("  conntrack   " + conn.UsageText(count, mx))
	}
	if m == nil || len(m.DhcpLans()) > 0 {
		var nr needsRootError
		if n, err := ActiveLeases(c); errors.As(err, &nr) {
			c.Println("  DHCP leases n/a (needs root)") // R-CLI-89: a permission error is not a service fault
		} else if err != nil {
			c.Println("  DHCP leases n/a (Kea not reachable)")
		} else {
			c.Printf("  DHCP leases %d active\n", n)
		}
	}

	if m != nil && len(m.Namespaces) > 0 {
		c.Println("\nVPN")
		vpnSection(c, m)
	}
	return 0
}

func vpnSection(c *cli.Ctx, m *model.Model) {
	now := c.Now().Unix()
	for _, ns := range m.Namespaces {
		r, err := runTool(c, "ip", "netns", "exec", ns.Name, "wg", "show", "all", "dump")
		if err != nil || r.Code != 0 {
			c.Printf("  %s: n/a (namespace not running, or need root)\n", ns.Name)
			continue
		}
		dump := ParseWgDump(r.Stdout)
		for _, t := range ns.Tunnels {
			d := dump[t.Name]
			if d == nil {
				c.Printf("  %s/%s: interface missing\n", ns.Name, t.Name)
				continue
			}
			byKey := map[string]*WgPeer{}
			for i := range d.Peers {
				byKey[d.Peers[i].PublicKey] = &d.Peers[i]
			}
			var up []string
			for _, peer := range t.Peers {
				live := byKey[peer.PublicKey]
				if live != nil && live.Handshake != 0 && now-live.Handshake <= Recent {
					flag := ""
					if t.EffectivePolicy(peer).HasInternet() {
						flag = " [INTERNET]"
					}
					up = append(up, fmt.Sprintf("    %s handshake %s ago  rx %s tx %s%s", pad(peer.Name, 20), cli.HumanAge(now-live.Handshake), cli.HumanBytes(live.Rx), cli.HumanBytes(live.Tx), flag))
				}
			}
			c.Printf("  %s/%s: %d/%d peers connected\n", ns.Name, t.Name, len(up), len(t.Peers))
			for _, l := range up {
				c.Println(l)
			}
		}
	}
}
