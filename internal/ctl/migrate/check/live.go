// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Live is the running system, read-only. The node implementation runs `ip`, `nft`, `birdc` and `systemctl` and reads the rendered Kea
// configuration; the tests give a fake.
type Live interface {
	Addrs() (map[string][]string, error) // interface -> its addresses as "10.0.0.1/24"
	Routes() ([]liveRoute, error)
	Ruleset() (string, error) // `nft list ruleset`
	Kea() (keaConf, error)
	Lookup(name string) ([]string, error) // A and AAAA from the node's resolver
	Bird() (map[string]string, error)     // neighbour address -> BGP state
	Active(unit string) string            // systemctl is-active
}

type liveRoute struct{ Dst, Gateway, Table string }

type keaConf struct {
	Pools        map[string][]string // subnet -> pools ("lo - hi")
	Reservations map[string]string   // MAC -> address
}

// node is Live on this machine. Every command runs once; its result is kept for the other rows.
type node struct {
	dnsServer string
	keaPath   string
	cache     map[string]any
	errs      map[string]error
}

// NewNode is Live on this machine: the resolver at dnsServer, the rendered Kea configuration at keaPath.
func NewNode(dnsServer, keaPath string) Live {
	return &node{dnsServer: dnsServer, keaPath: keaPath, cache: map[string]any{}, errs: map[string]error{}}
}

func (n *node) once(key string, f func() (any, error)) (any, error) {
	if v, ok := n.cache[key]; ok {
		return v, n.errs[key]
	}
	v, err := f()
	n.cache[key], n.errs[key] = v, err
	return v, err
}

func run(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("%s: %s", name, strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

func (n *node) Addrs() (map[string][]string, error) {
	v, err := n.once("addrs", func() (any, error) {
		b, err := run("ip", "-j", "addr", "show")
		if err != nil {
			return nil, err
		}
		var raw []struct {
			IfName   string `json:"ifname"`
			AddrInfo []struct {
				Local     string `json:"local"`
				Prefixlen int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, fmt.Errorf("ip -j addr: %w", err)
		}
		out := map[string][]string{}
		for _, i := range raw {
			for _, a := range i.AddrInfo {
				out[i.IfName] = append(out[i.IfName], fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
			}
		}
		return out, nil
	})
	m, _ := v.(map[string][]string)
	return m, err
}

func (n *node) Routes() ([]liveRoute, error) {
	v, err := n.once("routes", func() (any, error) {
		b, err := run("ip", "-j", "route", "show", "table", "all")
		if err != nil {
			return nil, err
		}
		var raw []liveRoute
		var js []map[string]any
		if err := json.Unmarshal(b, &js); err != nil {
			return nil, fmt.Errorf("ip -j route: %w", err)
		}
		for _, r := range js {
			lr := liveRoute{Dst: fmt.Sprint(r["dst"]), Table: "main"}
			if g, ok := r["gateway"].(string); ok {
				lr.Gateway = g
			}
			if t, ok := r["table"]; ok {
				lr.Table = fmt.Sprint(t)
			}
			raw = append(raw, lr)
		}
		return raw, nil
	})
	r, _ := v.([]liveRoute)
	return r, err
}

func (n *node) Ruleset() (string, error) {
	v, err := n.once("nft", func() (any, error) {
		b, err := run("nft", "list", "ruleset")
		return string(b), err
	})
	s, _ := v.(string)
	return s, err
}

func (n *node) Kea() (keaConf, error) {
	v, err := n.once("kea", func() (any, error) {
		b, err := os.ReadFile(n.keaPath)
		if err != nil {
			return keaConf{}, err
		}
		return parseKea(b)
	})
	k, _ := v.(keaConf)
	return k, err
}

// parseKea reads the subnets of a rendered kea-dhcp4.conf (plain JSON, as dmzd writes it).
func parseKea(b []byte) (keaConf, error) {
	var raw struct {
		Dhcp4 struct {
			Subnet4 []struct {
				Subnet string `json:"subnet"`
				Pools  []struct {
					Pool string `json:"pool"`
				} `json:"pools"`
				Reservations []struct {
					HW string `json:"hw-address"`
					IP string `json:"ip-address"`
				} `json:"reservations"`
			} `json:"subnet4"`
		} `json:"Dhcp4"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return keaConf{}, fmt.Errorf("kea config: %w", err)
	}
	k := keaConf{Pools: map[string][]string{}, Reservations: map[string]string{}}
	for _, s := range raw.Dhcp4.Subnet4 {
		for _, p := range s.Pools {
			k.Pools[s.Subnet] = append(k.Pools[s.Subnet], canonRange(p.Pool))
		}
		for _, r := range s.Reservations {
			k.Reservations[strings.ToLower(r.HW)] = r.IP
		}
	}
	return k, nil
}

func (n *node) Lookup(name string) ([]string, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, n.dnsServer)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupIPAddr(ctx, name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ip := range ips {
		out = append(out, ip.IP.String())
	}
	sort.Strings(out)
	return out, nil
}

func (n *node) Bird() (map[string]string, error) {
	v, err := n.once("bird", func() (any, error) {
		b, err := run("birdc", "show", "protocols", "all")
		if err != nil {
			return nil, err
		}
		return parseBird(string(b)), nil
	})
	m, _ := v.(map[string]string)
	return m, err
}

// parseBird reads `birdc show protocols all`: every protocol is a block that starts unindented; a BGP block has a "BGP state:" line and a
// "Neighbor address:" line. The head line's columns depend on BIRD's time format, so they are not read.
func parseBird(s string) map[string]string {
	out := map[string]string{}
	addr, state := "", ""
	flush := func() {
		if addr != "" && state != "" {
			out[addr] = state
		}
		addr, state = "", ""
	}
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case len(l) > 0 && l[0] != ' ' && l[0] != '\t':
			flush()
		case strings.HasPrefix(t, "BGP state:"):
			state = strings.TrimSpace(strings.TrimPrefix(t, "BGP state:"))
		case strings.HasPrefix(t, "Neighbor address:"):
			addr = strings.TrimSpace(strings.TrimPrefix(t, "Neighbor address:"))
		}
	}
	flush()
	return out
}

func (n *node) Active(unit string) string {
	b, _ := exec.Command("systemctl", "is-active", unit).Output()
	if s := strings.TrimSpace(string(b)); s != "" {
		return s
	}
	return "unknown"
}

// The probes: each checks one row's gateway.yml value against the system and says what it saw.

func addrProbe(addr string) probe {
	return func(l Live) (string, bool) {
		m, err := l.Addrs()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		for _, i := range sortedKeys(m) {
			for _, a := range m[i] {
				if a == addr {
					return "on " + i, true
				}
			}
		}
		return "not on any interface", false
	}
}

// vipProbe is addrProbe for an HA virtual address; Build forgives its absence on a node that holds no virtual address at all (the standby).
func vipProbe(addr string) probe { return addrProbe(addr) }

func wanProbe(name, addr string) probe {
	if addr != "dhcp" {
		return addrProbe(addr)
	}
	if name == "" {
		name = "wan0"
	}
	return func(l Live) (string, bool) {
		m, err := l.Addrs()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		for _, a := range m[name] {
			if strings.Contains(a, ".") {
				return name + " " + a + " (dhcp)", true
			}
		}
		return name + " has no IPv4 address", false
	}
}

func routeProbe(to, via string) probe {
	return func(l Live) (string, bool) {
		rs, err := l.Routes()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		var other []string
		for _, r := range rs {
			if canonNet(r.Dst) != to {
				continue
			}
			if r.Gateway == via {
				return "via " + r.Gateway + " (table " + r.Table + ")", true
			}
			other = append(other, "via "+r.Gateway+" (table "+r.Table+")")
		}
		if len(other) > 0 {
			return strings.Join(other, ", "), false
		}
		return "no route", false
	}
}

func poolProbe(subnet, rng string) probe {
	return func(l Live) (string, bool) {
		k, err := l.Kea()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		pools := k.Pools[subnet]
		for _, p := range pools {
			if p == rng {
				return "kea pool " + p, true
			}
		}
		if len(pools) == 0 {
			return "no kea pool for " + subnet, false
		}
		return "kea pool " + strings.Join(pools, ", "), false
	}
}

func reservationProbe(mac, ip string) probe {
	return func(l Live) (string, bool) {
		k, err := l.Kea()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		got, ok := k.Reservations[mac]
		if !ok {
			return "not in the kea config", false
		}
		return "kea " + got, got == ip
	}
}

func dnsProbe(name, yml string) probe {
	want := strings.Split(strings.SplitN(yml, " (only", 2)[0], ", ")
	sort.Strings(want)
	return func(l Live) (string, bool) {
		got, err := l.Lookup(name)
		if err != nil {
			return "lookup failed: " + err.Error(), false
		}
		g := strings.Join(got, ", ")
		return "resolves " + g, g == strings.Join(want, ", ")
	}
}

var countRe = regexp.MustCompile(`counter packets (\d+)`)

// forwardProbe finds the dnat rule that dmzd renders for a port forward: `<proto> dport <port> ... dnat ip to <to>[:<port>]`.
func forwardProbe(key, yml string) probe {
	pp, _, _ := strings.Cut(key, " on ")
	proto, port, _ := strings.Cut(pp, "/")
	to, _, _ := strings.Cut(yml, " from ")
	return func(l Live) (string, bool) {
		rs, err := l.Ruleset()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		for _, line := range strings.Split(rs, "\n") {
			if !strings.Contains(line, proto+" dport "+port+" ") || !strings.Contains(line, "dnat ip to ") {
				continue
			}
			got := line[strings.Index(line, "dnat ip to ")+len("dnat ip to "):]
			got, _, _ = strings.Cut(got, " ")
			if h, p, ok := strings.Cut(got, ":"); ok && p == port && !strings.Contains(to, ":") {
				got = h // dmzd writes the target port even when it equals the WAN port
			}
			if got != to {
				continue
			}
			s := "nft dnat " + got
			if m := countRe.FindStringSubmatch(line); m != nil {
				s += ", " + m[1] + " packets"
			}
			return s, true
		}
		return "no nft dnat rule", false
	}
}

func snatProbe(key, yml string) probe {
	from, _, _ := strings.Cut(key, " to ")
	wan, _, _ := strings.Cut(yml, " ")
	return func(l Live) (string, bool) {
		rs, err := l.Ruleset()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		for _, line := range strings.Split(rs, "\n") {
			if strings.Contains(line, "saddr "+canonNet(from)+" ") && strings.Contains(line, "snat ip to "+wan) {
				s := "nft snat " + wan
				if m := countRe.FindStringSubmatch(line); m != nil {
					s += ", " + m[1] + " packets"
				}
				return s, true
			}
		}
		return "no nft snat rule", false
	}
}

func bgpProbe(addr string) probe {
	return func(l Live) (string, bool) {
		m, err := l.Bird()
		if err != nil {
			return "cannot read: " + err.Error(), false
		}
		s, ok := m[addr]
		if !ok {
			return "no bird session", false
		}
		return "bird " + s, strings.HasPrefix(s, "Established")
	}
}

// services are the units gateway.yml needs running, each with why.
func services(dep any) [][2]string {
	out := [][2]string{{"dmzd.service", "the daemon"}, {"nftables.service", "the firewall"}}
	dhcp, dns := false, false
	for _, l := range lans(dep) {
		dhcp = dhcp || (on(get(l, "dhcp", "enabled"), true) && (str(get(l, "dhcp", "range")) != "" || len(list(l, "dhcp", "reservations")) > 0))
		dns = dns || on(get(l, "dns", "enabled"), true)
	}
	if dhcp {
		out = append(out, [2]string{"kea-dhcp4.service", "DHCP"})
	}
	if dns {
		out = append(out, [2]string{"dnsdist.service", "DNS"}, [2]string{"knot-resolver.service", "DNS"})
	}
	if on(get(dep, "routing", "bgp", "enabled"), false) || on(get(dep, "routing", "ospf", "enabled"), false) {
		out = append(out, [2]string{"bird.service", "routing"})
	}
	if on(get(dep, "ha", "enabled"), get(dep, "ha") != nil) {
		out = append(out, [2]string{"keepalived.service", "HA"})
	}
	return out
}
