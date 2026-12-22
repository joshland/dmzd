// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/policy"
)

// The main-namespace ruleset (spec 04-firewall.md, R-FW-*) and the hold ruleset (R-FW-1, R-SEC-*): one table `inet dmz`, replaced
// atomically. Chains: input, forward, output, drop_log, pol_<tunnel>[__<peer>] and inb_<tunnel>[__<peer>] (VPN policy, R-VPN-15),
// prerouting and postrouting (nat).

// heEndpointChecker is the address tunnelbroker.net pings a tunnel's new IPv4 endpoint from (report-63).
const heEndpointChecker = "66.220.2.74"

func init() { Register("firewall", renderFirewall) }

const (
	fwTable         = "dmz"
	fwICMP4         = "icmp4_src" // per-source meters (R-SEC-14)
	fwICMP6         = "icmp6_src"
	fwICMPRate      = 10
	fwICMPBurst     = 10
	fwWitnessPort   = 7947 // witness.DefaultPort: the nodes listen for the witness's notice and hello on it
	fwHoldICMP6Rate = 50   // per source, in the hold (R-FW-5)
	fwSSHRate       = 10   // new ssh connections per minute from one WAN source (R-SEC-15)
	fwSSHBurst      = 5
	fwSSH4          = "ssh4_src"
	fwSSH6          = "ssh6_src"
	fwHALeak        = "ha_leak"            // named counter: HA signalling that tried to leave on the shared WAN (R-SW-2)
	fwWANMcast      = "wan_mcast"          // named counter: multicast the box tried to send on the shared WAN
	fwDHCPRelayVIP  = "dhcp_relay_to_vip"  // named counter: DHCP a relay sent by unicast to a LAN VIP (R-DHCP-15)
	fwDHCPClientVIP = "dhcp_client_to_vip" // named counter: DHCP a client sent by unicast to a LAN VIP (R-DHCP-15)
	fwNatLeak       = "nat_leak"           // named counter: a packet that would have left the WAN with a LAN source after NAT (R-NAT-8)
	fwTunnelLeak    = "tunnel_leak"        // named counter: a packet towards a tunnel network that would have left through the wan group (R-FW-45)
	fwNatGuard      = "nat_guard"          // the chain after srcnat that drops it (R-NAT-8)
	fwHAUDPPorts    = 3780                 // conntrackd
	fwAPIPort       = 8443                 // the dmzd API listener (R-API-8); the service `api` in lan_to_local opens it
	fwHoldUnit      = "/etc/systemd/system/nftables.service.d/dmz.conf"
)

var identRE = regexp.MustCompile(`[^A-Za-z0-9_]`)

// fwIdent is the nft identifier of a name: every character outside [A-Za-z0-9_] becomes "_" (R-VPN-15).
// tunnelCounter is the name of a tunnel's accounting counter in one direction ("out": from this site's LANs into the tunnel, "in": back).
func tunnelCounter(tunnel, dir string) string {
	return "tun_" + fwIdent(tunnel) + "_" + dir
}

// tunnelCounterUnits is one unit per tunnel (a tunnel with several peers has one unit per peer; its counters are per tunnel).
func tunnelCounterUnits(units []fwUnit) []fwUnit {
	seen := map[string]bool{}
	var out []fwUnit
	for _, u := range units {
		if !seen[u.t.Name] {
			seen[u.t.Name] = true
			out = append(out, u)
		}
	}
	return out
}

// R-FW-12: ident(parts...): every character outside [A-Za-z0-9_] becomes _, parts joined with _
func fwIdent(parts ...string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = identRE.ReplaceAllString(p, "_")
	}
	return strings.Join(out, "_")
}

// dhcpVIPSenderSet is the dynamic set that holds the senders a DHCP-to-VIP counter counted (R-DHCP-15): `<counter>_src`; metrics.DHCPVIPSets reads them.
func dhcpVIPSenderSet(counter string) string { return counter + "_src" }

// R-FW-13: a rule comment has every " replaced by '
func fwQuote(s string) string { return strings.ReplaceAll(s, `"`, "'") }

// fwClip shortens a comment to the 128 bytes nft accepts, ending in "..." (R-FW-5).
func fwClip(s string) string {
	const limit = 128
	if len(s) <= limit {
		return s
	}
	b := []byte(s[:limit-3])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b) + "..."
}

func joinStr[T fmt.Stringer](l []T) string {
	s := make([]string, len(l))
	for i, x := range l {
		s[i] = x.String()
	}
	return strings.Join(s, ", ")
}

func fwNets(nets []netip.Prefix) string { return "{ " + joinStr(nets) + " }" }

func fwPorts(ranges [][2]int64) string {
	items := make([]string, len(ranges))
	for i, r := range ranges {
		if r[0] == r[1] {
			items[i] = strconv.FormatInt(r[0], 10)
		} else {
			items[i] = fmt.Sprintf("%d-%d", r[0], r[1])
		}
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

func fwProto(r *model.Rule) []string {
	if r.Proto == nil || *r.Proto == "" {
		return nil
	}
	switch {
	case *r.Proto == "icmp":
		return []string{"meta l4proto icmp"}
	case len(r.Ports) > 0:
		return []string{*r.Proto + " dport " + fwPorts(r.Ports)}
	}
	return []string{"meta l4proto " + *r.Proto}
}

// stripCounter removes the `counter ` statements of a rule outside its comment (performance.rule_counters: false, R-FW-6).
func stripCounter(rule string) string {
	body, comment := rule, ""
	if i := strings.Index(rule, ` comment "`); i >= 0 {
		body, comment = rule[:i], rule[i:]
	}
	var sb strings.Builder
	for i := 0; i < len(body); {
		if strings.HasPrefix(body[i:], "counter") && (i == 0 || !isWordOrDash(body[i-1])) {
			j := i + len("counter")
			k := j
			for k < len(body) && strings.IndexByte(" \t\n\r\f\v", body[k]) >= 0 {
				k++
			}
			if k > j {
				i = k
				continue
			}
		}
		sb.WriteByte(body[i])
		i++
	}
	return sb.String() + comment
}

func isWordOrDash(c byte) bool {
	return c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

type fwChain struct {
	name, header string
	rules        []string
	counters     bool
	named        map[int]bool // rules whose counter is a named one (R-DHCP-15): never stripped, whatever rule_counters says
}

func newChain(name, header string, counters bool) *fwChain {
	return &fwChain{name: name, header: header, counters: counters}
}

func (c *fwChain) add(rule string, comment ...string) {
	if len(comment) > 0 && comment[0] != "" {
		rule += ` comment "` + fwClip(fwQuote(comment[0])) + `"`
	}
	c.rules = append(c.rules, rule)
}

// addNamed adds a rule that feeds a named counter: rule_counters: false leaves it as written (R-FW-14).
func (c *fwChain) addNamed(rule string, comment ...string) {
	c.add(rule, comment...)
	if c.named == nil {
		c.named = map[int]bool{}
	}
	c.named[len(c.rules)-1] = true
}

func (c *fwChain) render() []string {
	out := []string{"    chain " + c.name + " {"}
	if c.header != "" {
		out = append(out, "        "+c.header)
	}
	for i, r := range c.rules {
		if !c.counters && !c.named[i] {
			r = stripCounter(r)
		}
		out = append(out, "        "+r)
	}
	return append(out, "    }")
}

func fwSet(name string, nets []netip.Prefix) []string { return fwSetT(name, "ipv4_addr", nets) }

// R-FW-10: an address set: type, flags interval, auto-merge, elements only when there are any
func fwSetT(name, typ string, nets []netip.Prefix) []string {
	out := []string{"    set " + name + " {", "        type " + typ, "        flags interval", "        auto-merge"}
	if len(nets) > 0 {
		out = append(out, "        elements = { "+joinStr(nets)+" }")
	}
	return append(out, "    }")
}

// fwMeter is a per-source bucket: `add @name { ip saddr limit rate ... }` fills it, idle entries expire (R-SEC-14).
// R-FW-11: a meter set (dynamic, with a timeout)
func fwMeter(name, typ, timeout string) []string {
	return []string{"    set " + name + " {", "        type " + typ, "        size 65535", "        flags dynamic,timeout",
		"        timeout " + timeout, "    }"}
}

// pfDport is the destination port match of a forward: 8080, or the range 8000-8010.
func pfDport(lo, hi int64) string {
	if hi == 0 {
		return strconv.FormatInt(lo, 10)
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

func pfLabel(pf model.PortForward) string {
	s := fmt.Sprintf("port forward %s/%s", pf.Proto, pfDport(pf.Port, pf.PortHi))
	if pf.WanIP != nil {
		s += " on " + pf.WanIP.String()
	}
	return s
}

func fwUniq(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// fwIfs is the nft interface match value: "a" for one name, { "a", "b" } for several.
// R-FW-12: an interface list: "a" for one distinct name, { ... } for more
func fwIfs(names []string) string {
	names = fwUniq(names)
	if len(names) == 1 {
		return `"` + names[0] + `"`
	}
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = `"` + n + `"`
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

// fwUnit is one policy unit: a peer with its own policy, or a tunnel (R-VPN-15).
type fwUnit struct {
	t      *model.Tunnel
	peer   *model.Peer
	policy *model.Policy
	out    string // pol_ chain
	in     string // inb_ chain
}

// nets is the endpoint networks the unit covers, both families (R-VPN-32); nets6 is the IPv6 part.
func (u fwUnit) nets() []netip.Prefix {
	if u.peer != nil {
		return u.peer.Networks()
	}
	return u.t.Networks()
}

func (u fwUnit) nets6() []netip.Prefix { return model.Nets6(u.nets()) }

// v4 reports that the unit has IPv4 networks to match (a tunnel unit always has its src_ set, possibly empty).
func (u fwUnit) v4() bool { return u.peer == nil || len(model.Nets4(u.peer.Networks())) > 0 }

func (u fwUnit) dest() string {
	if u.peer != nil {
		return fwNets(model.Nets4(u.peer.Networks()))
	}
	return "@src_" + fwIdent(u.t.Name)
}

// dest6 is the IPv6 destination/source match of the unit (R-VPN-32); only used when nets6 is not empty.
func (u fwUnit) dest6() string {
	if u.peer != nil {
		return fwNets(u.nets6())
	}
	return "@" + fwSrc6(u.t.Name)
}

func fwSrc6(tunnel string) string { return "src6_" + fwIdent(tunnel) }

// lan6Nets are the IPv6 prefixes of the LAN zones (the `lan` policy target for IPv6 sources).
func lan6Nets(m *model.Model) []netip.Prefix {
	var out []netip.Prefix
	for _, l := range m.Lans {
		if l.IPv6 != nil {
			out = append(out, l.IPv6.Prefix)
		}
	}
	return out
}

func (u fwUnit) label() string {
	if u.peer != nil {
		return u.t.Name + "/" + u.peer.Name
	}
	return u.t.Name
}

// fwUnits lists, per tunnel, the peers with their own policy first, then the tunnel-level unit (R-VPN-15).
// R-FW-30: the VPN units in order: per tunnel, each peer with its own policy, then the tunnel itself
func fwUnits(m *model.Model) []fwUnit {
	var out []fwUnit
	for _, t := range m.PolicyTunnels() {
		for _, p := range t.Peers {
			if p.Policy != nil {
				out = append(out, fwUnit{t, p, p.Policy, fwIdent("pol", t.Name, "", p.Name), fwIdent("inb", t.Name, "", p.Name)})
			}
		}
		out = append(out, fwUnit{t, nil, &t.Policy, fwIdent("pol", t.Name), fwIdent("inb", t.Name)})
	}
	return out
}

type labelled struct{ rule, label string }

// intoTunnel hands a packet bound for another tunnel to that tunnel's inbound policy, peer policies first (R-VPN-20).
// R-FW-32: tunnel to tunnel passes the source's outbound policy, then the destination's inbound
func intoTunnel(units []fwUnit, dest *model.Tunnel, match string) []string {
	var out []string
	for _, u := range units {
		if u.t == dest && u.v4() {
			s := "ip daddr " + u.dest() + " "
			if match != "" {
				s += match + " "
			}
			out = append(out, s+"counter jump "+u.in)
		}
	}
	return out
}

// intoTunnel6 is intoTunnel for IPv6 destinations (R-VPN-32): only the units that hold IPv6 networks.
func intoTunnel6(units []fwUnit, dest *model.Tunnel, match string) []string {
	var out []string
	for _, u := range units {
		if u.t == dest && len(u.nets6()) > 0 {
			s := "ip6 daddr " + u.dest6() + " "
			if match != "" {
				s += match + " "
			}
			out = append(out, s+"counter jump "+u.in)
		}
	}
	return out
}

// unitOverlaps reports whether the destination match of u can hold an address of pf (a tunnel unit holds the peer networks of its tunnel).
func unitOverlaps(u fwUnit, pf netip.Prefix) bool {
	nets := u.t.Networks()
	if u.peer != nil {
		nets = u.peer.Networks()
	}
	for _, n := range nets {
		if n.Overlaps(pf) {
			return true
		}
	}
	return false
}

func verdict(action string) string {
	if action == "permit" {
		return "counter accept"
	}
	return "counter jump drop_log"
}

// outStepRules is the nft rules of one outbound step (R-VPN-17 to R-VPN-20).
// R-FW-29, R-FW-31: a unit's outbound policy steps (a peer's own policy replaces the tunnel's)
func outStepRules(m *model.Model, units []fwUnit, t *model.Tunnel, p *model.Policy, st policy.Step) []labelled {
	var rules []string
	if st.Default && st.InternalOnly {
		rules = []string{"ip daddr @lan_nets counter accept"}
		if !t.Isolated {
			for _, o := range m.PolicyTunnels() {
				if o.Name != t.Name && !o.Isolated {
					rules = append(rules, intoTunnel(units, o, "")...)
				}
			}
		}
	} else if st.Default {
		rules = []string{"counter jump drop_log"}
	} else {
		r := st.Rule
		var parts []string
		switch r.Kind {
		case "lan":
			parts = append(parts, "ip daddr @lan_nets")
		case "net":
			if pf, _ := r.Value.(netip.Prefix); pf.Addr().Is6() {
				return nil // an IPv6 target is matched by outStepRules6 (R-VPN-32)
			}
			parts = append(parts, fmt.Sprintf("ip daddr %v", r.Value))
		case "tunnel":
			parts = append(parts, "ip daddr @src_"+fwIdent(fmt.Sprint(r.Value)))
		case "internet":
			parts = append(parts, fmt.Sprintf("oifname %q", m.Wan.Name))
			if !p.InternetAllowPrivate {
				parts = append(parts, "ip daddr != @bogons")
			}
		}
		parts = append(parts, fwProto(r)...)
		if r.Kind == "tunnel" && r.Action == "permit" {
			rules = intoTunnel(units, m.PolicyTunnel(fmt.Sprint(r.Value)), strings.Join(fwProto(r), " "))
		} else if r.Kind == "net" && r.Action == "permit" {
			// R-VPN-26 case 1 (Q-FW-7): a destination that is a peer network of another tunnel goes through that tunnel's inbound
			// chain; the rest of the cidr is accepted directly.
			pf, _ := r.Value.(netip.Prefix)
			for _, u := range units {
				if u.t.Name != t.Name && u.v4() && unitOverlaps(u, pf) {
					rules = append(rules, "ip daddr "+u.dest()+" "+strings.Join(parts, " ")+" jump "+u.in)
				}
			}
			rules = append(rules, strings.Join(append(parts, verdict(r.Action)), " "))
		} else {
			rules = []string{strings.Join(append(parts, verdict(r.Action)), " ")}
		}
	}
	out := make([]labelled, len(rules))
	for i, r := range rules {
		out[i] = labelled{r, st.Label}
	}
	return out
}

// outStepRules6 is the IPv6 half of an outbound step, for a unit that holds IPv6 networks (R-VPN-32): the same shape as the IPv4 rules
// with `ip6 daddr`. IPv6 internet egress is not built, so `internet` adds nothing here.
func outStepRules6(m *model.Model, units []fwUnit, u fwUnit, st policy.Step) []labelled {
	t := u.t
	var rules []string
	lan6 := lan6Nets(m)
	if st.Default {
		if !st.InternalOnly {
			return nil // the family-neutral `jump drop_log` is already there
		}
		if len(lan6) > 0 {
			rules = append(rules, "ip6 daddr "+fwNets(lan6)+" counter accept")
		}
		if !t.Isolated {
			for _, o := range m.PolicyTunnels() {
				if o.Name != t.Name && !o.Isolated {
					rules = append(rules, intoTunnel6(units, o, "")...)
				}
			}
		}
	} else {
		r := st.Rule
		var parts []string
		switch r.Kind {
		case "lan":
			if len(lan6) == 0 {
				return nil
			}
			parts = append(parts, "ip6 daddr "+fwNets(lan6))
		case "net":
			pf, _ := r.Value.(netip.Prefix)
			if !pf.Addr().Is6() {
				return nil
			}
			parts = append(parts, fmt.Sprintf("ip6 daddr %v", pf))
		case "tunnel":
			if len(model.Nets6(m.PolicyTunnel(fmt.Sprint(r.Value)).Networks())) == 0 {
				return nil
			}
			parts = append(parts, "ip6 daddr @"+fwSrc6(fmt.Sprint(r.Value)))
		default:
			return nil
		}
		parts = append(parts, fwProto(r)...)
		switch {
		case r.Kind == "tunnel" && r.Action == "permit":
			rules = intoTunnel6(units, m.PolicyTunnel(fmt.Sprint(r.Value)), strings.Join(fwProto(r), " "))
		case r.Kind == "net" && r.Action == "permit":
			pf, _ := r.Value.(netip.Prefix)
			for _, o := range units {
				if o.t.Name != t.Name && len(o.nets6()) > 0 && unitOverlaps(o, pf) {
					rules = append(rules, "ip6 daddr "+o.dest6()+" "+strings.Join(parts, " ")+" jump "+o.in)
				}
			}
			rules = append(rules, strings.Join(append(parts, verdict(r.Action)), " "))
		default:
			rules = []string{strings.Join(append(parts, verdict(r.Action)), " ")}
		}
	}
	out := make([]labelled, len(rules))
	for i, r := range rules {
		out[i] = labelled{r, st.Label}
	}
	return out
}

// inStepRules6 is the IPv6 half of an inbound step (R-VPN-32); none for a default step (the verdict is family-neutral).
func inStepRules6(m *model.Model, st policy.Step) []labelled {
	if st.Default {
		return nil
	}
	r := st.Rule
	var parts []string
	switch r.Kind {
	case "lan":
		lan6 := lan6Nets(m)
		if len(lan6) == 0 {
			return nil
		}
		parts = append(parts, "ip6 saddr "+fwNets(lan6))
	case "net":
		pf, _ := r.Value.(netip.Prefix)
		if !pf.Addr().Is6() {
			return nil
		}
		parts = append(parts, fmt.Sprintf("ip6 saddr %v", pf))
	case "tunnel":
		if len(model.Nets6(m.PolicyTunnel(fmt.Sprint(r.Value)).Networks())) == 0 {
			return nil
		}
		parts = append(parts, "ip6 saddr @"+fwSrc6(fmt.Sprint(r.Value)))
	default:
		return nil
	}
	parts = append(parts, fwProto(r)...)
	return []labelled{{strings.Join(append(parts, verdict(r.Action)), " "), st.Label}}
}

func inStepRules(st policy.Step) []labelled {
	if st.Default {
		return []labelled{{verdict(st.Action), st.Label}}
	}
	r := st.Rule
	var parts []string
	switch r.Kind {
	case "lan":
		parts = append(parts, "ip saddr @lan_nets")
	case "net":
		if pf, _ := r.Value.(netip.Prefix); pf.Addr().Is6() {
			return nil // matched by inStepRules6
		}
		parts = append(parts, fmt.Sprintf("ip saddr %v", r.Value))
	case "tunnel":
		parts = append(parts, "ip saddr @src_"+fwIdent(fmt.Sprint(r.Value)))
	}
	parts = append(parts, fwProto(r)...)
	return []labelled{{strings.Join(append(parts, verdict(r.Action)), " "), st.Label}}
}

// lanOf is the LAN interface names whose networks contain ip (all LANs when none does).
// fwdOut is the LAN interface a forward to ip leaves on (R-NAT-1, R-RT-3): the zone that holds ip, else the zone whose route
// carries it (a host behind a router, Q-FEAT-5), else every LAN.
func fwdOut(m *model.Model, ip netip.Addr) []string {
	for _, r := range m.Routes {
		if r.To.Contains(ip) && !inLanNets(m, ip) {
			for _, l := range m.Lans {
				if l.Zone == r.Zone {
					return []string{l.Name}
				}
			}
		}
	}
	return lanOf(m, ip, false)
}

func inLanNets(m *model.Model, ip netip.Addr) bool {
	for _, l := range m.Lans {
		for _, n := range l.Networks() {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// fromMatch is the `ip saddr` match of a port forward restricted to sources (R-NAT-1); empty for any source.
func fromMatch(from []netip.Prefix) string {
	if len(from) == 0 {
		return ""
	}
	return "ip saddr " + fwNets(from) + " "
}

// snatRule is one SNAT rule (R-NAT-2, R-NAT-3): the source, then the destination when set, then the tcp/udp source ports kept
// by a static_ports rule (no randomisation flag, Q-FW-10), then the translation.
func snatRule(m *model.Model, wan string, pin model.SnatPin) string {
	match := fmt.Sprintf(`oifname "%s" ip saddr %s `, m.AddrIface(pin.WanIP, wan), pin.Src) // R-MWAN-5: an uplink's address on that uplink
	if pin.To != nil {
		match += fmt.Sprintf("ip daddr %s ", pin.To)
	}
	if pin.Static {
		if len(pin.Ports) > 0 {
			match += "meta l4proto { tcp, udp } th sport " + fwPorts(pin.Ports) + " "
		} else {
			match += "meta l4proto { tcp, udp } "
		}
	}
	return match + fmt.Sprintf("counter snat ip to %s", pin.WanIP)
}

func snatLabel(pin model.SnatPin) string {
	label := fmt.Sprintf("pinned: %s -> %s", pin.Src, pin.WanIP)
	if pin.To != nil {
		label += " to " + pin.To.String()
	}
	if pin.Static {
		label += " (static ports)"
	}
	return label
}

func lanOf(m *model.Model, ip netip.Addr, six bool) []string {
	var hit, all []string
	for _, l := range m.Lans {
		all = append(all, l.Name)
		if six {
			if l.IPv6 != nil && l.IPv6.Prefix.Contains(ip) {
				hit = append(hit, l.Name)
				continue
			}
			for _, r := range m.Routes { // R-RT-3: a host in a network routed behind the zone belongs to the zone
				if r.Zone == l.Zone && r.To.Addr().Is6() && r.To.Contains(ip) {
					hit = append(hit, l.Name)
					break
				}
			}
			continue
		}
		for _, n := range l.Networks() {
			if n.Contains(ip) {
				hit = append(hit, l.Name)
				break
			}
		}
	}
	if len(hit) > 0 {
		return hit
	}
	return all
}

func natSource(m *model.Model) string {
	if a := m.NatSource(); a != nil {
		return a.String()
	}
	return ""
}

// buildFirewall renders /etc/dmz/nftables.nft (R-FW-2 to R-FW-35).
// R-FW-9: inside table inet dmz, the sets, meters and chains in the order of the spec, each only under its condition
func buildFirewall(m *model.Model) string {
	wan := m.Wan.Name
	tun := ""
	if m.Wan.IPv6 != nil && m.Wan.IPv6.Mode == "tunnel" {
		tun = m.Wan.TunnelName()
	}
	wanIfs := []string{wan}
	if tun != "" {
		wanIfs = append(wanIfs, tun) // the tunnel belongs to the wan group
	}
	// R-MWAN-5: every uplink is on the WAN side; side is the WAN and the uplinks (one name, written as before, without uplinks)
	side := []string{wan}
	for _, u := range m.Uplinks {
		side = append(side, u.Name)
		wanIfs = append(wanIfs, u.Name)
	}
	sideIfs := fwIfs(side)
	var lanNames []string
	for _, l := range m.Lans {
		lanNames = append(lanNames, l.Name)
	}
	multi := len(m.Lans) > 1
	var shared *model.SharedWan
	if m.Ha != nil {
		shared = m.Ha.Shared
	}
	ipv6 := m.IPv6On()
	lines := []string{
		"# dmzd. Do not edit; change /etc/dmz/gateway.yml.",
		"table inet " + fwTable,
		"delete table inet " + fwTable,
		"table inet " + fwTable + " {",
	}

	// sets
	lines = append(lines, fwSet("lan_nets", m.AllClientNets())...) // R-NAT-7: the zones, their routes and relay subnets, their remote networks
	lines = append(lines, fwSet("bogons", policy.PrivateNets())...)
	units := fwUnits(m)
	for _, t := range m.PolicyTunnels() {
		lines = append(lines, fwSet("src_"+fwIdent(t.Name), model.Nets4(t.Networks()))...)
		if n6 := model.Nets6(t.Networks()); len(n6) > 0 { // R-VPN-32
			lines = append(lines, fwSetT(fwSrc6(t.Name), "ipv6_addr", n6)...)
		}
	}
	lines = append(lines, fwMeter(fwICMP4, "ipv4_addr", "1m")...)
	if ipv6 {
		lines = append(lines, fwMeter(fwICMP6, "ipv6_addr", "1m")...)
	}
	wanSSH := false
	for _, s := range m.Firewall.WanToLocal {
		wanSSH = wanSSH || s == "ssh"
	}
	if wanSSH {
		lines = append(lines, fwMeter(fwSSH4, "ipv4_addr", "5m")...)
		if ipv6 {
			lines = append(lines, fwMeter(fwSSH6, "ipv6_addr", "5m")...)
		}
	}
	// R-SW-4: the flowtable never lists a shared WAN (it may not exist when the ruleset loads); rules match the WAN by name
	if m.Performance.Flowtable {
		var devs []string
		if shared == nil {
			devs = append(devs, wan)
		}
		devs = fwUniq(append(devs, lanNames...))
		q := make([]string, len(devs))
		for i, n := range devs {
			q[i] = `"` + n + `"`
		}
		lines = append(lines, "    flowtable ft {", "        hook ingress priority 0", "        devices = { "+strings.Join(q, ", ")+" }", "    }")
	}
	if shared != nil {
		lines = append(lines, "    counter "+fwHALeak+" {", "    }", "    counter "+fwWANMcast+" {", "    }")
	}
	dhcpVips := m.DhcpVips()
	if len(dhcpVips) > 0 { // R-DHCP-15: who sent DHCP to a LAN VIP, kept an hour after the last packet
		for _, c := range []string{fwDHCPRelayVIP, fwDHCPClientVIP} {
			lines = append(lines, "    counter "+c+" {", "    }")
			lines = append(lines, "    set "+dhcpVIPSenderSet(c)+" {", "        type ipv4_addr", "        size 1024", "        flags dynamic,timeout", "        timeout 1h", "    }")
		}
	}
	natGuard := len(m.ZonesToWan()) > 0 // R-NAT-8: exactly when the lan -> wan NAT rule of R-NAT-3 is rendered
	if natGuard {
		lines = append(lines, "    counter "+fwNatLeak+" {", "    }")
	}
	if len(m.PolicyTunnels()) > 0 { // R-FW-45: what the tunnel-network drops of the forward chain stopped
		lines = append(lines, "    counter "+fwTunnelLeak+" {", "    }")
	}
	if m.Performance.TunnelCounters {
		for _, u := range tunnelCounterUnits(units) {
			for _, dir := range []string{"out", "in"} {
				lines = append(lines, "    counter "+tunnelCounter(u.t.Name, dir)+" {", "    }")
			}
		}
	}
	lines = append(lines, fwRuleDecls(m)...) // R-FW-52, R-FW-55: alias sets and rule counters

	// drop_log
	cnt := m.Performance.RuleCounters
	// R-FW-34, R-LOG-2, R-LOG-3: every default drop and explicit deny goes through drop_log; the nflog copy at monitor.nflog_rate
	dl := newChain("drop_log", "", true)
	rate := ""
	if m.NflogRate != nil && *m.NflogRate != 0 {
		rate = fmt.Sprintf("limit rate %d/second ", *m.NflogRate)
	}
	dl.add(fmt.Sprintf(`%slog prefix "dmz-drop: " group %d`, rate, m.NflogGroup), "copy to netlink monitor (nflog)")
	dl.add(`limit rate 10/second log prefix "dmz-drop: "`, "kernel log, rate limited, for dmzctl")
	dl.add("counter drop")

	// antispoof: before conntrack, and before the input chain sees the box's own traffic (R-SEC-1, R-SEC-11)
	// R-FW-15, R-FW-16: antispoof per interface; IPv6 by fib, IPv4 by the kernel's rp_filter (no IPv4 fib rule)
	asp := newChain("antispoof", "type filter hook prerouting priority raw; policy accept;", cnt)
	var late *fwChain
	for _, l := range m.Lans {
		if l.Mode == "bird" { // a routing daemon may learn prefixes behind this LAN: the routes decide
			continue
		}
		if m.Routing != nil && m.Routing.BGP != nil && bgpNeighborOn(m, m.Routing.BGP, l) { // R-RTG-5: so does a BGP neighbor on it; the kernel's rp_filter (strict) still checks the source against the routes the neighbor installed
			continue
		}
		// R-RT-1, Q-RT-1: a network behind a router on this LAN (a route or relay subnet) is a legal source on it (else its replies are dropped as
		// spoofed); R-NAT-7: so is a remote network of the zone. ClientNets lists each once: a remote network may equal a relay subnet (Q-VAL-11).
		nets := m.ClientNets(l)
		nets = append(nets, netip.MustParsePrefix("0.0.0.0/32"))
		if m.StandbyRoute() && l == m.Lans[0] {
			// report-112, R-SW-35: the replies to the standby's own traffic come back through the VIP with the internet's addresses. Raw is before conntrack, so a
			// packet addressed to the node itself is left to antispoof_new below, which drops only a NEW flow with a foreign source.
			own := l.Addr.Addr.String()
			asp.add(fmt.Sprintf(`iifname "%s" ip saddr != %s ip daddr != %s counter drop`, l.Name, fwNets(nets), own), "spoofed IPv4 source on "+l.Name+" (not a reply to this node, report-112)")
			late = newChain("antispoof_new", "type filter hook prerouting priority mangle; policy accept;", cnt)
			late.add(fmt.Sprintf(`iifname "%s" ip daddr %s ip saddr != %s ct state new counter drop`, l.Name, own, fwNets(nets)), "spoofed IPv4 source to this node: only a reply (an established flow) may come from outside the LAN (report-112, R-SW-35)")
			continue
		}
		asp.add(fmt.Sprintf(`iifname "%s" ip saddr != %s counter drop`, l.Name, fwNets(nets)), "spoofed IPv4 source on "+l.Name)
	}
	if ipv6 {
		for _, l := range m.Lans {
			if l.IPv6 != nil {
				srcs := l.IPv6.Prefix.String()
				for _, r := range m.Routes { // R-RT-7: an IPv6 network routed behind this LAN is a legal source on it
					if r.Zone == l.Zone && r.To.Addr().Is6() {
						srcs += ", " + r.To.String()
					}
				}
				asp.add(fmt.Sprintf(`iifname "%s" ip6 saddr != { %s, fe80::/10, ::/128 } counter drop`, l.Name, srcs), "spoofed IPv6 source on "+l.Name)
			}
		}
		asp.add("ip6 saddr { fe80::/10, ::/128 } accept", "link-local and DAD sources")
		asp.add("meta nfproto ipv6 fib saddr . iif oif missing counter drop", "IPv6 source with no route back through the ingress interface")
	}

	// input
	inp := newChain("input", "type filter hook input priority filter; policy drop;", cnt)
	inp.add(`iif "lo" accept`)
	if len(dhcpVips) > 0 {
		// R-DHCP-15: DHCP sent by unicast to a LAN VIP is counted, never judged: no verdict, so the rules below decide as before. They come before
		// `ct state invalid drop` and `ct state established,related accept` so that every such packet passes them (a relay's datagrams to the VIP are one
		// conntrack flow, ESTABLISHED once anything answers it), and after `iif "lo"`, whose packets are the node's own. `meta pkttype host` and the VIP
		// as destination leave out every broadcast (255.255.255.255, the subnet broadcast): a DISCOVER never matches.
		vs := make([]netip.Addr, len(dhcpVips))
		for i, v := range dhcpVips {
			vs[i] = v.VIP
		}
		match := "meta pkttype host ip daddr { " + joinStr(uniqAddrs(vs)) + " }"
		inp.addNamed(fmt.Sprintf("%s udp sport 67 udp dport 67 counter name %s update @%s { ip saddr }", match, fwDHCPRelayVIP, dhcpVIPSenderSet(fwDHCPRelayVIP)),
			"R-DHCP-15: a relay sends DHCP to the VIP; count only, point it at the nodes' own addresses")
		inp.addNamed(fmt.Sprintf("%s udp sport 68 udp dport 67 counter name %s update @%s { ip saddr }", match, fwDHCPClientVIP, dhcpVIPSenderSet(fwDHCPClientVIP)),
			"R-DHCP-15: a client sends DHCP to the VIP; count only")
	}
	inp.add("ct state invalid drop")
	inp.add(fmt.Sprintf("meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } "+
		"add @%s { ip saddr limit rate over %d/second burst %d packets } counter drop", fwICMP4, fwICMPRate, fwICMPBurst),
		"ICMP flood limit per source (established ICMP flows included)")
	if ipv6 {
		inp.add(fmt.Sprintf("meta l4proto ipv6-icmp icmpv6 type echo-request "+
			"add @%s { ip6 saddr limit rate over %d/second burst %d packets } counter drop", fwICMP6, fwICMPRate, fwICMPBurst),
			"echo-request flood limit per source (IPv6)")
	}
	inp.add("ct state established,related accept")
	if ipv6 {
		inp.add("meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, "+
			"destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept", "icmpv6: neighbour discovery and errors")
	}
	const icmp = "meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept"

	// R-FW-18: service rules in the order of the configured list
	svc := func(zone string, services []string, comment string, outside bool) {
		for _, s := range services {
			switch s {
			case "icmp":
				inp.add(zone+" "+icmp, comment+" icmp")
				if ipv6 {
					inp.add(zone+" meta l4proto ipv6-icmp icmpv6 type echo-request accept", comment+" icmpv6 echo")
				}
			case "ssh":
				if outside { // R-SEC-15: new connections from the internet are metered per source address
					over := fmt.Sprintf("limit rate over %d/minute burst %d packets", fwSSHRate, fwSSHBurst)
					inp.add(fmt.Sprintf("%s tcp dport 22 ct state new add @%s { ip saddr %s } counter drop", zone, fwSSH4, over),
						comment+" ssh: new connections per source")
					if ipv6 {
						inp.add(fmt.Sprintf("%s tcp dport 22 ct state new add @%s { ip6 saddr %s } counter drop", zone, fwSSH6, over),
							comment+" ssh: new connections per source (IPv6)")
					}
				}
				inp.add(zone+" tcp dport 22 accept", comment+" ssh")
			case "api":
				if !outside { // R-API-8: never from the WAN side, whatever the list says
					inp.add(zone+" tcp dport "+strconv.Itoa(fwAPIPort)+" accept", comment+" dmzd api")
				}
			case "dhcp":
				// R-DHCP-6
				inp.add(zone+" udp dport 67 accept", comment+" dhcp server")
			case "dns":
				inp.add(zone+" meta l4proto { tcp, udp } th dport 53 accept", comment+" dns")
			}
		}
	}

	for _, r := range adminInputRules(m) {
		inp.add(r, "admin overlay: never filtered by a user rule")
	}
	for _, r := range linkOverlayInputRules(m) {
		inp.add(r, "HA link overlay (link-local mode)")
	}
	if m.Ha != nil { // R-SEC-8: the peer gets what HA needs and nothing else
		// R-HA-15: exactly these from the peer
		hl := fmt.Sprintf(`iifname "%s" ip saddr %s`, m.Ha.Link.Name, m.Ha.Peer)
		// R-FW-19: the HA peer rules, in order
		inp.add(hl+" ip protocol vrrp accept", "HA peer: vrrp")
		if m.Ha.Overlay.Active() { // R-SW-43: Kea HA and state sync ride the overlay; the unauthenticated native ports are gone
			inp.add(hl+" tcp dport 22 accept", "HA peer: ssh")
		} else { // not paired yet (Q-HA-28 option Z): the native ports stay until the overlay is active
			inp.add(fmt.Sprintf("%s udp dport %d accept", hl, fwHAUDPPorts), "HA peer: conntrackd state sync")
			inp.add(hl+" tcp dport { 22, 8000 } accept", "HA peer: ssh, kea ha api")
		}
		if m.Ha.SyncKeyFile != "" { // the guard runs in every pair with a sync key, a VIP pair too (Q-HA-18, R-HA-33, report-56); without one it refuses to start
			inp.add(fmt.Sprintf("%s tcp dport %d accept", hl, m.Ha.SyncPort), "HA peer: guard sync channel")
		}
		inp.add(hl+" meta l4proto icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept", "HA peer: ping")
		if wl := m.Ha.WitnessLease; wl != nil { // contract ha-lease 9.13: the witness's notice and hello arrive on the witness's own port number
			fam := "ip"
			if wl.Addr.Is6() {
				fam = "ip6"
			}
			inp.add(fmt.Sprintf("%s saddr %s udp dport %d accept", fam, wl.Addr, fwWitnessPort), "HA lease witness: notice and hello (R-SW-29)")
		}
		for _, r := range haLinkLocalRules(m) { // Q-HA-9
			inp.add(r.rule, r.comment)
		}
	}
	for _, r := range append(append(fwVPNSpoof(m), fwGuard(m)...), fwUserRules(m, true)...) { // R-FW-61, R-FW-56, R-FW-55: after the fixed rules, before the presets
		inp.addNamed(r.rule, r.comment)
	}
	for _, l := range m.Lans {
		services := m.Firewall.LanToLocal
		if l.ToLocal != nil {
			services = l.ToLocal
		}
		c := "lan"
		if multi {
			c = "lan " + l.Zone
		}
		svc(fmt.Sprintf(`iifname "%s"`, l.Name), services, c, false)
		if a := m.API; a != nil && a.Iface == l.Name { // R-API-14: api.listen admits its own port on the LAN that carries the address, nowhere else
			fam := "ip"
			if a.Addr.Is6() {
				fam = "ip6"
			}
			inp.add(fmt.Sprintf(`iifname "%s" %s daddr %s tcp dport %d accept`, l.Name, fam, a.Addr, a.Port), c+" dmzd api listener (api.listen)")
		}
		for _, lp := range m.Firewall.LocalPorts { // R-FW-41: extra ports on this zone's interface only, after the services
			if rule, why := localPortRule(lp, l); rule != "" {
				inp.add(rule, c+" "+why)
			}
		}
		if m.ServesTime(l) { // R-TIME-6: NTP is accepted from a served zone only, never from the WAN side
			inp.add(fmt.Sprintf(`iifname "%s" udp dport 123 accept`, l.Name), c+" ntp server")
		} else if shared != nil && m.Time != nil && l == m.Lan0() && shared.PeerLan.IsValid() { // R-TIME-12: the standby follows the active node over the LAN
			inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s udp dport 123 accept`, l.Name, shared.PeerLan), "HA peer: ntp follower")
		}
	}
	if m.Routing != nil && m.Routing.BGP != nil { // R-RTG-5, Q-RTG-2: a neighbor may open its session from its own address on the interface it lives on; nobody else reaches tcp 179
		for _, n := range m.Routing.BGP.Neighbors {
			if n.ConnectOnly {
				continue // this node always opens the session: nothing is admitted inbound
			}
			if dev := m.NeighborDev(n); dev != "" {
				inp.add(BGPAdmitRule(dev, n.Address), "bgp "+n.Name)
			}
		}
	}
	if shared != nil { // the underlay is not a zone: nothing from it, except what wan_to_local allows on the lab address
		if shared.UnderlayAddr != nil {
			svc(fmt.Sprintf(`iifname "%s"`, shared.Underlay), m.Firewall.WanToLocal, "underlay", true)
		}
		inp.add(fmt.Sprintf(`iifname "%s" jump drop_log`, shared.Underlay), "the shared WAN's underlay is not a zone")
	}
	svc("iifname "+sideIfs, m.Firewall.WanToLocal, "wan", true)
	for _, r := range publishInputRules(m, wan) { // R-FW-47
		inp.add(r, "published by name (firewall.publish)")
	}
	if tun != "" {
		t6 := m.Wan.IPv6.Tunnel
		// R-FW-20: 6in4 from the broker and its reachability ping, before the tunnel's services
		inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s meta l4proto 41 accept`, wan, t6.Server), "6in4 from the broker "+t6.Server.String())
		inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s meta l4proto icmp icmp type echo-request limit rate 5/second accept`, wan, t6.Server),
			"tunnel broker reachability ping")
		if t6.Update != nil { // report-63: tunnelbroker.net pings a new endpoint from its checker before it accepts an update (R-HE-4, R-HE-6)
			inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s meta l4proto icmp icmp type echo-request limit rate 5/second accept`, wan, heEndpointChecker),
				"tunnelbroker.net endpoint check (the update is refused without a reply)")
		}
		svc(fmt.Sprintf(`iifname "%s"`, tun), m.Firewall.WanToLocal, "wan tunnel", true)
	}
	if m.Wan.DHCP {
		var src, why string
		// R-FW-21: a DHCP WAN admits its server's answers (pinned to wan.dhcp_servers when set)
		if len(m.Wan.DHCPServers) > 0 { // R-SEC-24: wan.dhcp_servers pins the answers to the named servers
			src = "ip saddr " + "{ " + joinStr(m.Wan.DHCPServers) + " }" + " "
			why = "wan dhcp client (pinned servers)"
		} else {
			src = "ip saddr != 127.0.0.0/8 ip saddr != @lan_nets "
			why = "wan dhcp client"
		}
		inp.add(fmt.Sprintf(`iifname "%s" %sudp sport 67 udp dport 68 accept`, wan, src), why)
	}
	for _, u := range m.Uplinks { // R-MWAN-5: a DHCP uplink admits its server's answers as the WAN does
		if !u.DHCP {
			continue
		}
		src, why := "ip saddr != 127.0.0.0/8 ip saddr != @lan_nets ", "uplink "+u.Name+" dhcp client"
		if len(u.DHCPServers) > 0 {
			src, why = "ip saddr "+"{ "+joinStr(u.DHCPServers)+" }"+" ", "uplink "+u.Name+" dhcp client (pinned servers)"
		}
		inp.add(fmt.Sprintf(`iifname "%s" %sudp sport 67 udp dport 68 accept`, u.Name, src), why)
	}
	portSet := map[int64]bool{}
	var ports []int64
	for _, t := range m.Tunnels() {
		if !portSet[t.ListenPort] {
			portSet[t.ListenPort] = true
			ports = append(ports, t.ListenPort)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	if len(ports) > 0 {
		ps := make([]string, len(ports))
		for i, p := range ports {
			ps[i] = strconv.FormatInt(p, 10)
		}
		inp.add(fmt.Sprintf(`iifname "%s" udp dport { %s } accept`, wan, strings.Join(ps, ", ")), "wireguard")
	}
	for _, t := range m.IPsecTunnels() { // R-IPSEC-10: IKE, NAT-T and ESP from the configured peer to the tunnel's local address, and nothing else for IPsec
		match := fmt.Sprintf(`iifname "%s" `, wan)
		if t.IPsec.PeerAddr.IsValid() {
			match += "ip saddr " + t.IPsec.PeerAddr.String() + " "
		}
		if la, ok := m.IPsecLocalAddr(t); ok {
			match += "ip daddr " + la.String() + " "
		}
		inp.add(match+"udp dport { 500, 4500 } accept", "ipsec "+t.Name+" ike")
		inp.add(match+"meta l4proto esp accept", "ipsec "+t.Name+" esp")
	}
	anyDNS := false
	for _, l := range m.Lans {
		anyDNS = anyDNS || l.Dns.Enabled
	}
	// R-FW-22: per namespace, per tunnel: the rules from the namespace's veth
	for _, ns := range m.Namespaces {
		v := ns.VethHost()
		for _, t := range ns.PolicyTunnels() {
			sset := "@src_" + fwIdent(t.Name)
			inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s %s`, v, sset, icmp), "vpn "+t.Name+" icmp")
			if len(t.Dns) > 0 && anyDNS {
				inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s meta l4proto { tcp, udp } th dport 53 accept`, v, sset), "vpn "+t.Name+" dns")
			}
			if len(model.Nets6(t.Networks())) > 0 { // R-VPN-32: the IPv6 networks behind the tunnel reach the gateway as the IPv4 ones do
				s6 := "@" + fwSrc6(t.Name)
				inp.add(fmt.Sprintf(`iifname "%s" ip6 saddr %s meta l4proto ipv6-icmp icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept`, v, s6), "vpn "+t.Name+" icmpv6")
				if len(t.Dns) > 0 && anyDNS {
					inp.add(fmt.Sprintf(`iifname "%s" ip6 saddr %s meta l4proto { tcp, udp } th dport 53 accept`, v, s6), "vpn "+t.Name+" dns6")
				}
			}
			for _, p := range t.Peers {
				if p.Routing == "bird" && p.IP != nil {
					inp.add(fmt.Sprintf(`iifname "%s" ip saddr %s ip daddr %s tcp dport 179 accept`, v, p.IP, p.BgpSource), "bgp "+p.Name)
				}
			}
		}
	}
	inp.add("meta pkttype { broadcast, multicast } drop")
	inp.add("jump drop_log")

	// forward
	// R-FW-28: the forward chain has no path from the wan group or the underlay to a LAN but port forwards and inbound pinholes
	fwd := newChain("forward", "type filter hook forward priority filter; policy drop;", cnt)
	fwd.add("ct state invalid drop")
	if tun != "" { // a SYN through the tunnel must fit its MTU
		for _, d := range []string{"oifname", "iifname"} {
			fwd.add(fmt.Sprintf(`%s "%s" meta l4proto tcp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu`, d, tun),
				"MSS clamp to the tunnel MTU")
		}
	}
	// R-FW-45 (Q-FW-19): a tunnel's networks never leave through the wan group, new or established: while a namespace's route is missing the
	// packet would take the default route, leave unencrypted and be masqueraded, and the entry would keep that NAT after the route returns
	for _, tu := range m.PolicyTunnels() {
		set := fwIdent(tu.Name)
		if len(model.Nets4(tu.Networks())) > 0 {
			fwd.addNamed(fmt.Sprintf("oifname %s ip daddr @src_%s counter name %s drop", fwIfs(wanIfs), set, fwTunnelLeak), "R-FW-45: tunnel "+tu.Name+" never through the wan")
		}
		if len(model.Nets6(tu.Networks())) > 0 {
			fwd.addNamed(fmt.Sprintf("oifname %s ip6 daddr @%s counter name %s drop", fwIfs(wanIfs), fwSrc6(tu.Name), fwTunnelLeak), "R-FW-45: tunnel "+tu.Name+" never through the wan")
		}
	}
	if m.Performance.Flowtable {
		fwd.add("ct state established meta l4proto { tcp, udp } flow add @ft", "software flow offload")
	}
	if m.Performance.TunnelCounters {
		// accounting (performance.tunnel_counters): the established traffic is accepted below, before the VPN policy, so the policy's rule counters see
		// only connection setup; these count every packet of each tunnel, one counter per direction
		for _, u := range tunnelCounterUnits(units) {
			v := m.NsOf(u.t).VethHost()
			fwd.add(fmt.Sprintf(`iifname %s oifname "%s" counter name "%s"`, fwIfs(lanNames), v, tunnelCounter(u.t.Name, "out")), "accounting: "+u.t.Name+" out")
			fwd.add(fmt.Sprintf(`iifname "%s" oifname %s counter name "%s"`, v, fwIfs(lanNames), tunnelCounter(u.t.Name, "in")), "accounting: "+u.t.Name+" in")
		}
	}
	fwd.add("ct state established,related accept")
	if ipv6 {
		fwd.add("meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept",
			"icmpv6 errors (path MTU discovery)")
	}
	// R-FW-55, R-FW-61: the user rules before the VPN jumps, which are a VPN zone's presets; a VPN zone a rule names first drops what is not from it
	for _, r := range append(fwVPNSpoof(m), fwUserRules(m, false)...) {
		fwd.addNamed(r.rule, r.comment)
	}
	var polChains []*fwChain
	for _, u := range units {
		v := m.NsOf(u.t).VethHost()
		if u.peer != nil {
			if u.v4() {
				fwd.add(fmt.Sprintf(`iifname "%s" ip saddr %s jump %s`, v, u.dest(), u.out), fmt.Sprintf("vpn %s policy", u.label()))
			}
		} else {
			fwd.add(fmt.Sprintf(`iifname "%s" ip saddr @src_%s jump %s`, v, fwIdent(u.t.Name), u.out), fmt.Sprintf("vpn %s policy", u.label()))
		}
		if len(u.nets6()) > 0 { // R-VPN-32
			fwd.add(fmt.Sprintf(`iifname "%s" ip6 saddr %s jump %s`, v, u.dest6(), u.out), fmt.Sprintf("vpn %s policy (ipv6)", u.label()))
		}
		c := newChain(u.out, "", cnt)
		for _, st := range policy.OutboundSteps(u.policy) {
			for _, r := range outStepRules(m, units, u.t, u.policy, st) {
				c.add(r.rule, u.label()+": "+r.label)
			}
			if len(u.nets6()) > 0 {
				for _, r := range outStepRules6(m, units, u, st) {
					c.add(r.rule, u.label()+": "+r.label)
				}
			}
		}
		polChains = append(polChains, c)
	}
	for _, u := range units {
		v := m.NsOf(u.t).VethHost()
		if u.v4() {
			fwd.add(fmt.Sprintf(`iifname %s oifname "%s" ip daddr %s jump %s`, fwIfs(lanNames), v, u.dest(), u.in), "lan -> vpn "+u.label())
		}
		if len(u.nets6()) > 0 { // R-VPN-32
			fwd.add(fmt.Sprintf(`iifname %s oifname "%s" ip6 daddr %s jump %s`, fwIfs(lanNames), v, u.dest6(), u.in), "lan -> vpn "+u.label()+" (ipv6)")
		}
		c := newChain(u.in, "", cnt)
		for _, st := range policy.InboundSteps(u.policy) {
			for _, r := range inStepRules(st) {
				c.add(r.rule, "inbound "+u.label()+": "+r.label)
			}
			if len(u.nets6()) > 0 {
				for _, r := range inStepRules6(m, st) {
					c.add(r.rule, "inbound "+u.label()+": "+r.label)
				}
			}
		}
		polChains = append(polChains, c)
	}
	// R-FW-24: each firewall.zones entry renders its from/to/action rule
	for _, z := range m.Firewall.Zones { // explicit zone-to-zone rules first: the first match wins
		a, b := m.Zone(z.Src), m.Zone(z.Dst)
		act := "counter jump drop_log"
		if z.Action == "allow" {
			act = "accept"
		}
		fwd.add(fmt.Sprintf(`iifname "%s" oifname "%s" %s`, a.Name, b.Name, act), fmt.Sprintf("zone %s -> %s: %s", z.Src, z.Dst, z.Action))
	}
	if multi {
		if m.Firewall.BetweenZones == "allow" {
			fwd.add(fmt.Sprintf("iifname %s oifname %s accept", fwIfs(lanNames), fwIfs(lanNames)), "between lan zones")
		} else { // R-SEC-9: a zone reaches another only where firewall.zones says allow
			for _, n := range lanNames {
				// R-FW-25: LAN to LAN after the zone rules
				fwd.add(fmt.Sprintf(`iifname "%s" oifname "%s" accept`, n, n), "within one lan zone")
			}
		}
	} else if len(m.Lan0().Networks()) > 1 {
		fwd.add(fmt.Sprintf(`iifname "%s" oifname "%s" accept`, lanNames[0], lanNames[0]), "between lan networks")
	} else if m.Routing != nil && m.Routing.BGP != nil && bgpNeighborOn(m, m.Routing.BGP, m.Lan0()) { // R-RTG-5: what the neighbor announces is behind the same interface
		fwd.add(fmt.Sprintf(`iifname "%s" oifname "%s" accept`, lanNames[0], lanNames[0]), "bgp neighbor zone: forward within the zone")
	}
	toWan := m.ZonesToWan()
	if len(toWan) > 0 {
		fwd.add(fmt.Sprintf("iifname %s oifname %s accept", fwIfs(toWan), fwIfs(wanIfs)), "lan -> wan")
	}
	// R-FW-26: per port forward, the forward rule for the DNATed flow
	for _, pf := range m.Firewall.PortForwards {
		fwd.add(fmt.Sprintf(`iifname %s oifname %s %sip daddr %s %s dport %s ct status dnat counter accept`,
			sideIfs, fwIfs(fwdOut(m, pf.To)), fromMatch(pf.From), pf.To, pf.Proto, pfDport(pf.ToPort, pf.FwdHi())), pfLabel(pf))
	}
	// R-FW-27: per firewall.inbound pinhole
	// R-V6-7: no NAT66, a pinhole is the only way in
	for _, ph := range m.Firewall.Inbound { // IPv6 is routed, not NATed: an explicit pinhole is the only way in from the WAN
		src := ""
		if ph.Src == "wan" {
			src = "iifname " + fwIfs(wanIfs) + " "
		}
		var rule string
		switch {
		case ph.Proto == "icmp":
			rule = "meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 20/second counter accept"
		case len(ph.Ports) > 0:
			rule = fmt.Sprintf("%s dport %s counter accept", ph.Proto, fwPorts(ph.Ports))
		default:
			rule = fmt.Sprintf("meta l4proto %s counter accept", ph.Proto)
		}
		fwd.add(fmt.Sprintf("%soifname %s ip6 daddr %s %s", src, fwIfs(lanOf(m, ph.To, true)), ph.To, rule),
			fmt.Sprintf("ipv6 pinhole %s to %s", ph.Proto, ph.To))
	}
	fwd.add("jump drop_log")

	// R-FW-33: output (policy accept) is empty except with its listed cases
	out := newChain("output", "type filter hook output priority filter; policy accept;", true)
	if shared != nil { // R-SW-2: no HA signalling ever leaves towards the ISP; a non-zero counter is a defect
		leave := fwIfs([]string{wan, shared.Underlay})
		out.add(fmt.Sprintf("oifname %s ip protocol vrrp counter name %s drop", leave, fwHALeak), "R-SW-2: vrrp must not leave on the WAN")
		out.add(fmt.Sprintf("oifname %s udp dport %d counter name %s drop", leave, fwHAUDPPorts, fwHALeak), "R-SW-2: conntrackd sync must not leave on the WAN")
		out.add(fmt.Sprintf("oifname %s tcp dport %d counter name %s drop", leave, shared.SyncPort, fwHALeak), "R-SW-2: guard sync must not leave on the WAN")
		// R-SW-17: a silent WAN, multicast dropped and counted
		out.add(fmt.Sprintf("oifname %s ip daddr 224.0.0.0/4 counter name %s drop", leave, fwWANMcast),
			"the ISP side hears no multicast from the box (LLMNR, mDNS, IGMP)")
	}

	for _, r := range publishOutputRules(m) { // R-FW-48
		out.add(r, "the publishing proxy reaches its servers only")
	}

	// nat
	pre := newChain("prerouting", "type nat hook prerouting priority dstnat;", cnt)
	wanAddrs := m.WanAddresses()
	if m.Ha != nil && m.Wan.Addr != nil {
		var vips []model.Iface
		if m.Ha.VipWan != nil {
			vips = append(vips, *m.Ha.VipWan)
		}
		for _, a := range append(vips, m.Ha.VipSecondary...) {
			if m.Wan.Addr.Net.Contains(a.Addr) {
				wanAddrs = append(wanAddrs, a.Addr)
			}
		}
	}
	for _, u := range m.Uplinks { // R-MWAN-5: a forward answers on every member's address; with a DHCP member the address is not known here
		if u.Addr == nil || m.Wan.DHCP {
			wanAddrs = nil
			break
		}
		wanAddrs = append(wanAddrs, u.Addr.Addr)
	}
	wanAddrs = uniqAddrs(wanAddrs)
	for _, pf := range m.Firewall.PortForwards {
		match := "iifname " + sideIfs + " "
		if pf.WanIP != nil {
			if i := m.AddrIface(*pf.WanIP, ""); i != "" { // R-MWAN-5: an uplink's address only on that uplink
				match = fmt.Sprintf(`iifname "%s" `, i)
			}
			match += fmt.Sprintf("ip daddr %s ", pf.WanIP)
		} else if len(wanAddrs) > 0 {
			match += "ip daddr " + "{ " + joinStr(wanAddrs) + " }" + " "
		}
		match += fromMatch(pf.From)
		if pf.PortHi != 0 { // a range keeps its ports: the address is rewritten, the port is not
			pre.add(fmt.Sprintf("%s%s dport %s counter dnat ip to %s", match, pf.Proto, pfDport(pf.Port, pf.PortHi), pf.To), pfLabel(pf))
			continue
		}
		pre.add(fmt.Sprintf("%s%s dport %d counter dnat ip to %s:%d", match, pf.Proto, pf.Port, pf.To, pf.ToPort), pfLabel(pf))
	}

	post := newChain("postrouting", "type nat hook postrouting priority srcnat;", cnt)
	// R-IPSEC-25 (report-121): an XFRM interface hands its plaintext packet to the main namespace's postrouting with the WAN as the output device, before
	// the encryption; no source NAT may rewrite it (the SA's policy would no longer match and it would leave in the clear)
	ipsecOut := len(m.IPsecTunnels()) > 0
	if ipsecOut {
		post.add("rt ipsec exists accept", "R-IPSEC-25: a packet IPsec encrypts keeps its source")
	}
	postBase := len(post.rules)
	for _, pin := range m.Firewall.Snat { // first: a pinned host must not fall into a broader rule (R-NAT-2: the first match wins)
		post.add(snatRule(m, wan, pin), snatLabel(pin))
	}
	for _, nr := range m.Firewall.Nat { // R-NAT-11: the table, in order, after the pins and before the broader rules
		if rule, why := natTableRule(m, wan, sideIfs, nr); rule != "" {
			post.add(rule, why)
		}
	}
	var keys []string
	egress := map[string][]netip.Prefix{}
	for _, u := range units {
		if !u.policy.HasInternet() {
			continue
		}
		key := natSource(m)
		if u.policy.EgressIP != nil {
			key = u.policy.EgressIP.String()
		}
		var targets []netip.Prefix
		if u.peer != nil {
			targets = u.peer.Networks()
		} else {
			for _, p := range u.t.Peers {
				if p.Policy == nil {
					targets = append(targets, p.Networks()...)
				}
			}
		}
		if _, ok := egress[key]; !ok {
			keys = append(keys, key)
		}
		egress[key] = append(egress[key], model.Nets4(targets)...) // IPv6 internet egress is not built (R-VPN-32)
	}
	for _, key := range keys {
		nets := egress[key]
		if len(nets) == 0 {
			continue
		}
		nat, why := "masquerade", "vpn internet egress"
		if key != "" {
			nat, why = "snat ip to "+key, "vpn internet egress via "+key
		}
		post.add(fmt.Sprintf(`oifname %s ip saddr %s counter %s`, sideIfs, fwNets(nets), nat), why)
	}
	if len(toWan) > 0 {
		sr, sw := splitSnatRules(m, wan) // R-SPLIT-6: a slice's clients leave from the slice's WAN VIP
		for i := range sr {
			post.add(sr[i], sw[i])
		}
		nat := "masquerade"
		if s := natSource(m); s != "" {
			nat = "snat ip to " + s
		}
		post.add(fmt.Sprintf(`oifname %s ip saddr @lan_nets counter %s`, sideIfs, nat), "lan -> wan")
	}
	if len(m.Members()) > 0 {
		// R-MWAN-5: the box's own connection got its source address from the first route lookup, before mwan_out marked it for another member; it
		// leaves with that member's address. A source that is already an address of the way out (a socket bound to it) is left alone.
		post.add(fmt.Sprintf(`oifname %s fib saddr type local fib saddr . oif type != local counter masquerade`, sideIfs),
			"the box's own connection leaves by another member: its address")
	}

	var chains []*fwChain
	if len(asp.rules) > 0 {
		chains = append(chains, asp)
	}
	if late != nil {
		chains = append(chains, late)
	}
	chains = append(chains, inp, fwd, out, dl)
	chains = append(chains, polChains...)
	if len(pre.rules) > 0 {
		chains = append(chains, pre)
	}
	if len(post.rules) > postBase {
		chains = append(chains, post)
	}
	if natGuard {
		// R-NAT-8: the NAT core rewrites the source at srcnat (100), so this chain sees the translated packet. One that still has a LAN source belongs to
		// a conntrack entry without a source NAT binding (report-84): it never leaves; the counter raises AL-NAT-1 and the daemon deletes the entry (R-NAT-9).
		g := newChain(fwNatGuard, "type filter hook postrouting priority srcnat + 10; policy accept;", cnt)
		skip := ""
		var none []netip.Prefix
		for _, nr := range m.Firewall.Nat { // R-NAT-11: a source the table leaves untranslated is meant to leave as it is
			if nr.Action == "none" {
				none = append(none, model.Nets4(m.NatSources(nr))...)
			}
		}
		if len(none) > 0 {
			skip = "ip saddr != " + fwNets(none) + " "
		}
		ipsec := ""
		if ipsecOut { // R-IPSEC-25: the plaintext of a packet IPsec is about to encrypt is not a leak
			ipsec = "rt ipsec missing "
		}
		g.addNamed(fmt.Sprintf(`oifname %s %sip saddr @lan_nets %scounter name %s drop`, sideIfs, skip, ipsec, fwNatLeak), "R-NAT-8: a LAN source after NAT (an entry without NAT) never leaves")
		chains = append(chains, g)
	}
	chains = append(chains, mwanChains(m, tun != "")...)
	for _, c := range chains {
		lines = append(lines, c.render()...)
	}
	lines = append(lines, "}")
	return strings.Join(lines, "\n") + "\n"
}

func uniqAddrs(l []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range l {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// llHeartbeatPort is the link-local heartbeat's UDP port: a copy of ll.DefaultPort in internal/ha/ll (the renderer does not import it) (Q-HA-9).
const llHeartbeatPort = 7946

type haLLRule struct{ rule, comment string }

// haLinkLocalRules are the input rules of the link-local HA link (Q-HA-9, schema v2): on the HA interface and each heartbeat interface,
// neighbour discovery (without it the link does not come up; router solicitation and advert are not accepted, accept_ra is 0) and the
// heartbeat UDP from fe80::/10 to fe80::/10 or ff02::1. Nil for v1 and for mode v4.
func haLinkLocalRules(m *model.Model) []haLLRule {
	if !m.Ha.LinkLocal() {
		return splitElectorRules(m, nil)
	}
	ifs := []string{m.Ha.Link.Name}
	for _, n := range m.Ha.LinkMode.HeartbeatInterfaces {
		if n != m.Ha.Link.Name {
			ifs = append(ifs, n)
		}
	}
	var out []haLLRule
	for _, n := range ifs {
		out = append(out,
			haLLRule{fmt.Sprintf(`iifname "%s" meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept`, n),
				"HA link-local (Q-HA-9) " + n + ": neighbour discovery"},
			haLLRule{fmt.Sprintf(`iifname "%s" ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::1 } udp dport %d accept`, n, llHeartbeatPort),
				"HA link-local (Q-HA-9) " + n + ": heartbeat"})
	}
	return splitElectorRules(m, out)
}

// splitElectorRules add keepalive-dmzd's paths of a split node to the HA link's (R-SPLIT-11, R-ELECT-17, R-ELECT-21): neighbour discovery and
// UDP 7946 from fe80::/10 to fe80::/10 on every LAN zone, never on the WAN. The HA link keeps its rules above (a split pair's link is link-local).
// The frames are signed and each path's queue is bounded in the host, so a flood on one path cannot starve another; nft only keeps the rest out.
func splitElectorRules(m *model.Model, out []haLLRule) []haLLRule {
	if !m.SplitLive() {
		return out
	}
	have := map[string]bool{}
	for _, r := range out {
		have[r.rule] = true
	}
	for _, l := range m.Lans {
		for _, r := range []haLLRule{
			{fmt.Sprintf(`iifname "%s" meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept`, l.Name),
				"split-ha elector (R-SPLIT-11) " + l.Name + ": neighbour discovery"},
			{fmt.Sprintf(`iifname "%s" ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp dport %d accept`, l.Name, llHeartbeatPort),
				"split-ha elector (R-SPLIT-11) " + l.Name + ": heartbeat"},
		} {
			if !have[r.rule] {
				out = append(out, r)
			}
		}
	}
	return out
}

// buildHold renders /etc/dmz/nftables.hold: nothing forwarded, nothing accepted from outside but what is needed to reach the box and
// to bring the network up (R-FW-1, R-SEC-26 hold_ssh). The real ruleset replaces it atomically; when it fails to load this one stays.
func buildHold(m *model.Model) string {
	wanGroup := []string{m.Wan.Name}
	if m.Wan.IPv6 != nil && m.Wan.IPv6.Mode == "tunnel" {
		wanGroup = append(wanGroup, m.Wan.TunnelName())
	}
	if m.Ha != nil && m.Ha.Shared != nil { // the physical NIC under the shared WAN faces the ISP too
		wanGroup = append(wanGroup, m.Ha.Shared.Underlay)
	}
	for _, u := range m.Uplinks { // R-MWAN-5: so do the uplinks
		wanGroup = append(wanGroup, u.Name)
	}
	// R-FW-5, R-FW-6 (Q-FW-11): ssh from the WAN side is metered per source; `lan` admits no WAN ssh at all.
	var ssh []string
	switch m.Firewall.HoldSSH {
	case "all":
		over := fmt.Sprintf("limit rate over %d/minute burst %d packets", fwSSHRate, fwSSHBurst)
		wan := "iifname " + fwIfs(wanGroup)
		ssh = []string{
			fmt.Sprintf("%s tcp dport 22 ct state new add @%s { ip saddr %s } drop", wan, fwSSH4, over),
			fmt.Sprintf("%s tcp dport 22 ct state new add @%s { ip6 saddr %s } drop", wan, fwSSH6, over),
			"tcp dport 22 accept",
		}
	case "lan":
		ssh = holdLANSSH(m, wanGroup)
	}
	const icmp6Types = "{ echo-request, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, " +
		"destination-unreachable, packet-too-big, time-exceeded, parameter-problem }"
	lines := []string{
		"# dmzd. The hold ruleset: fail closed until /etc/dmz/nftables.nft is loaded.",
		"# ssh while it is in force (firewall.hold_ssh): " + m.Firewall.HoldSSH,
	}
	if m.Firewall.HoldStrict {
		lines = append(lines, "# ssh only from the configured networks (firewall.hold_strict)")
	}
	lines = append(lines,
		"table inet "+fwTable,
		"delete table inet "+fwTable,
		"table inet "+fwTable+" {",
	)
	lines = append(lines, fwMeter(fwICMP4, "ipv4_addr", "1m")...)
	lines = append(lines, fwMeter(fwICMP6, "ipv6_addr", "1m")...)
	if m.Firewall.HoldSSH == "all" {
		lines = append(lines, fwMeter(fwSSH4, "ipv4_addr", "5m")...)
		lines = append(lines, fwMeter(fwSSH6, "ipv6_addr", "5m")...)
	}
	lines = append(lines,
		"    chain input {",
		"        type filter hook input priority filter; policy drop;",
		`        iif "lo" accept`,
		"        ct state invalid drop",
		"        ct state established,related accept",
		fmt.Sprintf("        meta l4proto icmp icmp type echo-request add @%s { ip saddr limit rate over %d/second burst %d packets } drop",
			fwICMP4, fwICMPRate, fwICMPBurst),
		"        meta l4proto icmp icmp type echo-request accept",
		fmt.Sprintf("        meta l4proto ipv6-icmp icmpv6 type %s add @%s { ip6 saddr limit rate over %d/second burst %d packets } drop",
			icmp6Types, fwICMP6, fwHoldICMP6Rate, fwHoldICMP6Rate),
		// neighbour discovery from off-link is spoofable; a genuine one has hop limit 255
		"        meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
		"        meta l4proto ipv6-icmp icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept",
		"        udp sport 67 udp dport 68 accept          # a DHCPv4 client's answers: networkd has to be able to get its lease",
		"        udp sport 547 udp dport 546 accept        # and DHCPv6",
	)
	for _, r := range ssh {
		lines = append(lines, "        "+r)
	}
	for _, r := range adminInputRules(m) {
		lines = append(lines, "        "+r+"                  # the admin overlay (schema v2)")
	}
	for _, r := range linkOverlayInputRules(m) {
		lines = append(lines, "        "+r+"                  # the HA link overlay (link-local mode)")
	}
	for _, r := range haLinkLocalRules(m) {
		lines = append(lines, "        "+r.rule+"                  # "+r.comment)
	}
	lines = append(lines, "    }", "    chain forward {", "        type filter hook forward priority filter; policy drop;", "    }", "}")
	return strings.Join(lines, "\n") + "\n"
}

func renderFirewall(m *model.Model, p *plan.Plan) {
	p.AddPackage("nftables")
	p.AddFile(paths.NftHold, buildHold(m), plan.Component("hold"), plan.Mode(0o644), plan.Validate(sbin(m, "nft")+" -c -f %s"))
	// R-FW-7: the drop-in resets ExecStart= and loads the hold, then the main ruleset
	p.AddFile(fwHoldUnit,
		"# dmzd: the hold ruleset first, then the real one. A real ruleset that fails to load fails the\n"+
			"# unit (systemctl --failed) and leaves the hold in force.\n"+
			"[Service]\n"+
			"ExecStart=\n"+
			"ExecStart="+sbin(m, "nft")+" -f "+paths.NftHold+"\n"+
			"ExecStart=/bin/sh -c 'test ! -e "+paths.NftFile+" || exec "+sbin(m, "nft")+" -f "+paths.NftFile+"'\n",
		plan.Component("hold"), plan.Mode(0o644), plan.Notify("daemon-reload"))
	p.AddService("nftables.service", "hold", true, "")
	p.Own(paths.NftHold, fwHoldUnit)
	p.AddFile(paths.NftFile, buildFirewall(m), plan.Component("firewall"), plan.Mode(0o644), plan.Notify("reload nftables"),
		plan.Validate(sbin(m, "nft")+" -c -f %s"))
	p.AddFile(paths.NftConf,
		"#!"+sbin(m, "nft")+" -f\n# dmzd: loads only its own table.\n"+`include "`+paths.NftFile+`"`+"\n",
		plan.Component("firewall"), plan.Mode(0o644), plan.Notify("reload nftables"))
	// a oneshot loader: enable it for boot, never ask for "started", or every apply reports a change
	p.AddService("nftables.service", "firewall", true, "")
	p.Own(paths.NftFile)
}

// BGPAdmitRule is the input-chain rule that admits one BGP neighbor's session (Q-RTG-2): the doctor and the self-test look for exactly this text in the loaded ruleset.
func BGPAdmitRule(dev string, addr netip.Addr) string {
	return fmt.Sprintf(`iifname "%s" ip saddr %s tcp dport 179 accept`, dev, addr)
}

// bgpNeighborOn is whether a BGP neighbor (connect_only or not) sits on this LAN zone: the networks it announces are reached through that interface (R-RTG-5).
func bgpNeighborOn(m *model.Model, b *model.BGP, l *model.Lan) bool {
	for _, n := range b.Neighbors {
		if m.NeighborDev(n) == l.Name {
			return true
		}
	}
	return false
}

// localPortRule renders one firewall.local_ports entry for the LAN zone l (R-FW-41), or "" when the entry names other zones only.
func localPortRule(lp model.LocalPort, l *model.Lan) (rule, why string) {
	if len(lp.Zones) > 0 && !slices.Contains(lp.Zones, l.Zone) {
		return "", ""
	}
	r := fmt.Sprintf(`iifname "%s" `, l.Name)
	if len(lp.From) > 0 {
		src := make([]string, len(lp.From))
		for i, p := range lp.From {
			src[i] = p.String()
		}
		r += "ip saddr { " + strings.Join(src, ", ") + " } "
	}
	port := strconv.FormatInt(lp.Port, 10)
	if lp.PortHi > 0 {
		port += "-" + strconv.FormatInt(lp.PortHi, 10)
	}
	why = "local " + lp.Proto + " " + port
	if lp.Comment != "" {
		why += ": " + lp.Comment
	}
	return r + lp.Proto + " dport " + port + " accept", why
}

// natTableRule renders one firewall.nat entry (R-NAT-11). `none` accepts, which ends the chain for the packet, so no later rule translates it.
// `auto` is the implicit rule's action (the shared address, else the VIP, else masquerade); an entry's own address makes it a snat.
func natTableRule(m *model.Model, wan, sideIfs string, nr model.NatRule) (string, string) {
	nets := model.Nets4(m.NatSources(nr))
	if len(nets) == 0 {
		return "", ""
	}
	match := fmt.Sprintf(`oifname %s ip saddr %s counter `, sideIfs, fwNets(nets)) // R-MWAN-5: none, auto and masquerade on every member
	if nr.Address != nil {                                                         // an address is the WAN's: only there
		match = fmt.Sprintf(`oifname "%s" ip saddr %s counter `, m.AddrIface(*nr.Address, wan), fwNets(nets))
	}
	why := "nat: " + nr.From + " -> wan " + nr.Action
	switch {
	case nr.Action == "none":
		return match + "accept", why
	case nr.Address != nil:
		return match + "snat ip to " + nr.Address.String(), why + " via " + nr.Address.String()
	case nr.Action == "snat":
		return "", ""
	}
	if s := natSource(m); s != "" {
		return match + "snat ip to " + s, why + " via " + s
	}
	return match + "masquerade", why
}

// mwanChains are the multi-WAN chains (R-MWAN-5), last in the table; none without uplinks. A new connection that arrives on a member keeps that member;
// a new IPv4 connection from anywhere else takes the mark mwan_pick sets (the selector of multiwan.md section 3 rewrites that chain); every packet carries its
// connection's mark into the routing decision, which the member's policy rule turns into its table (R-MWAN-3).
func mwanChains(m *model.Model, tunnel bool) []*fwChain {
	members := m.Members()
	if members == nil {
		return nil
	}
	pre := newChain("mwan_pre", "type filter hook prerouting priority mangle; policy accept;", true)
	for _, x := range members {
		pre.add(fmt.Sprintf(`iifname "%s" ct state new ct mark set 0x%x`, x.Name, x.Mark()), x.Name+": inbound stays on it")
	}
	pre.add("ct state new ct mark 0 meta nfproto ipv4 jump mwan_pick")
	pre.add("meta mark set ct mark")
	out := newChain("mwan_out", "type route hook output priority mangle; policy accept;", true)
	out.add("ct state new meta mark != 0 ct mark set meta mark", "a socket's own mark wins (the uplink checks)")
	if tunnel {
		out.add(fmt.Sprintf("ct state new ip protocol 41 ct mark set 0x%x", members[0].Mark()), "the 6in4 tunnel leaves by the wan")
	}
	out.add("ct state new ct mark 0 jump mwan_own")
	out.add("ct state new ct mark 0 meta nfproto ipv4 jump mwan_pick")
	out.add("meta mark set ct mark")
	own := newChain("mwan_own", "", true) // R-MWAN-7: the selector keeps only the pins of members that are up
	for _, x := range members {
		if x.Addr != nil {
			own.rules = append(own.rules, mwan.OwnRule(x.Name, x.Addr.Addr.String(), x.Mark()))
		}
	}
	pick := newChain("mwan_pick", "", true)
	ms := m.PickMembers()
	up := make([]bool, len(ms))
	for i := range up {
		up[i] = true
	}
	pick.rules = append(pick.rules, mwan.PickRule(mwan.Choose(ms, up), "rendered"))
	return []*fwChain{pre, out, own, pick}
}
