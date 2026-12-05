// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// What the running Arch box has today: its ethernet interfaces, addresses, default route and resolvers. Read from `ip -j addr show`, `ip -j route show default` and
// /etc/resolv.conf, so the draft configuration reproduces the network the box already has (the management link keeps its address).

// NIC is one ethernet interface.
type NIC struct {
	Name    string
	MAC     string
	Up      bool
	Addr    netip.Prefix // the first IPv4 address; invalid when there is none
	Dynamic bool         // the address came from DHCP
}

// Net is the discovered network.
type Net struct {
	Hostname string
	NICs     []NIC
	Default  string     // the interface of the default route
	Gateway  netip.Addr // its next hop
	DHCPDef  bool       // the default route was learned by DHCP
	DNS      []netip.Addr
	Mgmt     string // the interface the administrator's SSH session arrives on, "" if unknown
}

var virtual = regexp.MustCompile(`^(lo|docker\d*|veth.*|br-.*|virbr.*|vnet.*|wg.*|tun.*|tap.*|dummy.*|wgadm-.*|he-.*|dmz-.*)$`)

type ipAddr struct {
	Ifname   string `json:"ifname"`
	LinkType string `json:"link_type"`
	Address  string `json:"address"`
	Oper     string `json:"operstate"`
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
		Dynamic   bool   `json:"dynamic"`
	} `json:"addr_info"`
}

// ParseNet builds a Net from the outputs of the three sources.
func ParseNet(hostname, addrJSON, routeJSON, resolv, sshLocalIP string) (*Net, error) {
	var addrs []ipAddr
	if err := json.Unmarshal([]byte(addrJSON), &addrs); err != nil {
		return nil, fmt.Errorf("ip -j addr show: %w", err)
	}
	n := &Net{Hostname: hostname}
	for _, a := range addrs {
		if a.LinkType != "ether" || virtual.MatchString(a.Ifname) || a.Address == "" {
			continue
		}
		nic := NIC{Name: a.Ifname, MAC: strings.ToLower(a.Address), Up: strings.EqualFold(a.Oper, "UP")}
		for _, ai := range a.AddrInfo {
			if ai.Family == "inet" {
				if ip, err := netip.ParseAddr(ai.Local); err == nil && !nic.Addr.IsValid() {
					nic.Addr, nic.Dynamic = netip.PrefixFrom(ip, ai.Prefixlen), ai.Dynamic
				}
			}
		}
		n.NICs = append(n.NICs, nic)
	}
	if ip, err := netip.ParseAddr(sshLocalIP); err == nil {
		for _, a := range addrs {
			for _, ai := range a.AddrInfo {
				if l, err := netip.ParseAddr(ai.Local); err == nil && l == ip {
					n.Mgmt = a.Ifname
				}
			}
		}
	}
	sort.Slice(n.NICs, func(i, j int) bool { return n.NICs[i].Name < n.NICs[j].Name })
	var routes []struct {
		Dst, Gateway, Dev, Protocol string
	}
	if err := json.Unmarshal([]byte(routeJSON), &routes); err == nil {
		for _, r := range routes {
			if r.Dst == "default" && n.Default == "" {
				n.Default = r.Dev
				n.Gateway, _ = netip.ParseAddr(r.Gateway)
				n.DHCPDef = r.Protocol == "dhcp"
			}
		}
	}
	for _, ln := range strings.Split(resolv, "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(f[1]); err == nil && ip.Is4() && !ip.IsLoopback() {
				n.DNS = append(n.DNS, ip)
			}
		}
	}
	return n, nil
}

// Draft is a gateway.yml for the box, and the notes the operator must read before applying it.
type Draft struct {
	YAML  string
	Notes []string
}

// MakeDraft turns the discovered network into a standalone configuration (schema v1): the interface with the default route becomes the WAN and keeps its address
// (DHCP stays DHCP), the next ethernet interface becomes the LAN. A second interface with no address gets 192.168.1.1/24 and a DHCP range, as a starting point.
func MakeDraft(n *Net, now string) Draft { return MakeDraftFor(n, now, "", "") }

// NICByNameOrMAC finds a discovered NIC by its name or MAC.
func NICByNameOrMAC(n *Net, s string) (*NIC, bool) {
	for i := range n.NICs {
		if n.NICs[i].Name == s || strings.EqualFold(n.NICs[i].MAC, s) {
			return &n.NICs[i], true
		}
	}
	return nil, false
}

// MakeDraftFor is MakeDraft with the roles named by the admin (R-CLI-70, Q-CLI-21): a non-empty wanName or lanName (name or MAC, already checked to exist by
// the caller) replaces the guess; the default route's NIC is only the guess for the WAN, and its gateway belongs to that NIC.
func MakeDraftFor(n *Net, now, wanName, lanName string) Draft {
	var d Draft
	var wan, lan *NIC
	if wanName != "" {
		wan, _ = NICByNameOrMAC(n, wanName)
	}
	for i := range n.NICs {
		if wan == nil && n.NICs[i].Name == n.Default {
			wan = &n.NICs[i]
		}
	}
	if lanName != "" {
		if l, ok := NICByNameOrMAC(n, lanName); ok && (wan == nil || l.Name != wan.Name) {
			lan = l
		}
	}
	if wan == nil && len(n.NICs) > 0 { // no default route: the first interface with an address, else the first
		wan = &n.NICs[0]
		for i := range n.NICs {
			if n.NICs[i].Addr.IsValid() {
				wan = &n.NICs[i]
				break
			}
		}
		d.Notes = append(d.Notes, "no default route: "+wan.Name+" was taken as the WAN; check it")
	}
	for i := range n.NICs {
		if wan != nil && n.NICs[i].Name != wan.Name && lan == nil {
			lan = &n.NICs[i]
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Draft written by `dmzctl host adopt` on %s from the running system. Review every line before `dmzctl host takeover`.\n", now)
	b.WriteString("schema_version: 2\n") // R-CFG-55
	host := cleanHostname(n.Hostname)
	if host != strings.TrimSpace(n.Hostname) {
		d.Notes = append(d.Notes, fmt.Sprintf("hostname: the machine is called %q; gateway.yml takes one lowercase label, so the draft says %q", n.Hostname, host))
	}
	fmt.Fprintf(&b, "hostname: %s\n", host)
	if wan == nil {
		b.WriteString("# no ethernet interface was found: fill in wan and lan by hand\n")
		d.Notes = append(d.Notes, "no ethernet interface found")
		d.YAML = b.String()
		return d
	}
	fmt.Fprintf(&b, "wan:\n  match: {mac: \"%s\"}\n  name: wan0              # the interface %s is renamed to this\n  mode: gateway\n", wan.MAC, wan.Name)
	isDefault := wan.Name == n.Default
	switch {
	case wan.Dynamic || (isDefault && n.DHCPDef):
		b.WriteString("  address: dhcp\n")
	case wan.Addr.IsValid():
		fmt.Fprintf(&b, "  address: %s\n", wan.Addr)
		if n.Gateway.IsValid() && (isDefault || wan.Addr.Masked().Contains(n.Gateway)) {
			fmt.Fprintf(&b, "  gateway: %s\n", n.Gateway)
		}
	default:
		b.WriteString("  address: dhcp           # the interface had no IPv4 address\n")
		d.Notes = append(d.Notes, wan.Name+" has no IPv4 address: the WAN is set to DHCP")
	}
	if len(n.DNS) > 0 && !(wan.Dynamic || (isDefault && n.DHCPDef)) {
		var s []string
		for _, ip := range n.DNS {
			s = append(s, ip.String())
		}
		fmt.Fprintf(&b, "  dns: [%s]\n", strings.Join(s, ", "))
	}
	if lan == nil {
		b.WriteString("lan:\n  match: {mac: \"REPLACE-WITH-THE-LAN-NIC-MAC\"}   # EDIT: this box has one ethernet interface; add a second one and put its MAC here\n  name: lan0\n  address: 192.168.1.1/24\n  dhcp: {enabled: false}\n")
		d.Notes = append(d.Notes, "only one ethernet interface found: the lan section is a placeholder (the draft does not validate until you give it a real MAC)")
	} else {
		addr := "192.168.1.1/24"
		if lan.Addr.IsValid() {
			addr = lan.Addr.String()
		} else {
			d.Notes = append(d.Notes, lan.Name+" has no address: the LAN is 192.168.1.1/24")
		}
		fmt.Fprintf(&b, "lan:\n  match: {mac: \"%s\"}\n  name: lan0              # the interface %s is renamed to this\n  address: %s\n", lan.MAC, lan.Name, addr)
		if p := netip.MustParsePrefix(addr); p.Bits() == 24 && p.Addr().Is4() {
			o := p.Addr().As4()
			fmt.Fprintf(&b, "  dhcp: {range: \"%d.%d.%d.100 - %d.%d.%d.199\"}\n", o[0], o[1], o[2], o[0], o[1], o[2])
		} else {
			b.WriteString("  dhcp: {enabled: false}\n")
		}
	}
	wanLocal, holdLine := "[icmp]", ""
	if wan != nil && n.Mgmt == wan.Name {
		wanLocal, holdLine = "[icmp, ssh]", "  hold_ssh: all           # the hold ruleset of the apply keeps ssh open on the WAN too (R-CLI-52 F1)\n"
		d.Notes = append(d.Notes, "your SSH session arrives on the WAN interface "+wan.Name+": wan_to_local keeps ssh open so the takeover does not cut you off; remove it once you manage the box from the LAN")
	} else if n.Mgmt == "" {
		d.Notes = append(d.Notes, "the interface of your SSH session is unknown (not logged in over SSH?): wan_to_local is [icmp]; add ssh if you reach the box from the WAN side")
	}
	fmt.Fprintf(&b, "firewall:\n  lan_to_wan: allow\n  wan_to_local: %s\n  lan_to_local: [ssh, dhcp, dns, icmp]\n%s", wanLocal, holdLine)
	d.YAML = b.String()
	return d
}

// reHostLabel is what gateway.yml's `hostname` must be: one lowercase label (the validator's rule).
var reHostLabel = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`)

func validHostnameLabel(s string) bool { return reHostLabel.MatchString(s) }

// cleanHostname turns the machine's hostname into a valid gateway.yml hostname: the first label of a fully qualified name, lowercased, anything but letters, digits
// and hyphens replaced by a hyphen, hyphens trimmed from both ends, at most 63 characters; "gateway" when nothing is left.
func cleanHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i >= 0 {
		h = h[:i]
	}
	var b strings.Builder
	for _, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		return "gateway"
	}
	return out
}

// Discover is the network the box has now (the source of `host adopt` and of `dmzctl takeover`, R-CLI-70).
func Discover(c *cli.Ctx) (*Net, error) { return discover(c) }

// CleanHostname is the machine name as a valid gateway.yml hostname (R-CLI-70).
func CleanHostname(h string) string { return cleanHostname(h) }
