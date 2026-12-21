// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// An evaluator of *Sense filter rules for the replay (R-FW-59): what pf decides for one IPv4 packet entering one interface. It reads the export
// itself, with none of the migrator's code, so a wrong migration cannot also make the expectation wrong.
//
// pf's order on an interface: floating rules, then the rules of each interface group the interface is in, then the interface's own rules; in each
// list the export's order (OPNsense: the MVC list, then the legacy one). A quick rule that matches decides; a non-quick match is remembered and
// the last one decides when no quick rule matches; with no match the default is block. The implicit rules *Sense adds (anti-lockout, DHCP, bogons)
// are not modelled: the replay keeps its probes away from them.

type xnode struct {
	name string
	text string
	kids []*xnode
}

func parseXML(r io.Reader) (*xnode, error) {
	dec := xml.NewDecoder(r)
	var stack []*xnode
	var root *xnode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return root, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xnode{name: t.Name.Local}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.kids = append(p.kids, n)
			} else {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(t)
			}
		}
	}
}

func (n *xnode) kid(name string) *xnode {
	if n == nil {
		return nil
	}
	for _, k := range n.kids {
		if k.name == name {
			return k
		}
	}
	return nil
}

func (n *xnode) path(names ...string) *xnode {
	for _, s := range names {
		n = n.kid(s)
	}
	return n
}

func (n *xnode) str(name string) string {
	if k := n.kid(name); k != nil {
		return strings.TrimSpace(k.text)
	}
	return ""
}

func (n *xnode) all(name string) []*xnode {
	if n == nil {
		return nil
	}
	var out []*xnode
	for _, k := range n.kids {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

// sendpoint is one side of a rule: a network token (any, an interface key, <key>ip, (self), an alias, an address or a network), negation, a port token.
type sendpoint struct {
	net, port string
	not       bool
}

type srule struct {
	n               int // its place among the enabled filter rules, in the migrator's order (MVC, then legacy)
	descr           string
	ifaces          []string // interface keys or group names
	action          string   // pass, block, reject
	quick, floating bool
	dir, family     string
	proto           string // lower case; "" is any
	src, dst        sendpoint
}

type sense struct {
	ifaces  map[string]netip.Prefix // key -> the interface's address with its prefix
	groups  map[string][]string     // group -> member keys
	aliases map[string]salias
	rules   []srule
}

type salias struct {
	typ   string
	items []string
}

func loadSense(data []byte) (*sense, error) {
	root, err := parseXML(strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	s := &sense{ifaces: map[string]netip.Prefix{}, groups: map[string][]string{}, aliases: map[string]salias{}}
	for _, i := range root.path("interfaces").kids {
		if i.str("enable") == "" && i.name != "wan" && i.name != "lan" {
			continue
		}
		a, err1 := netip.ParseAddr(i.str("ipaddr"))
		bits, err2 := strconv.Atoi(i.str("subnet"))
		if err1 == nil && err2 == nil && a.Is4() {
			s.ifaces[i.name] = netip.PrefixFrom(a, bits)
		}
	}
	for _, g := range root.path("ifgroups").all("ifgroupentry") {
		s.groups[g.str("ifname")] = strings.Fields(g.str("members"))
	}
	for _, a := range root.path("OPNsense", "Firewall", "Alias", "aliases").all("alias") { // OPNsense: newline separated content
		if a.str("enabled") == "0" {
			continue
		}
		s.aliases[a.str("name")] = salias{typ: a.str("type"), items: strings.Fields(a.str("content"))}
	}
	for _, a := range root.path("aliases").all("alias") { // pfSense and older OPNsense: space separated address
		s.aliases[a.str("name")] = salias{typ: a.str("type"), items: strings.Fields(a.str("address"))}
	}
	n := 0
	mvc := root.path("OPNsense", "Firewall", "Filter", "rules").all("rule")
	seqs := make([]int, len(mvc))
	sorted := true
	for i, r := range mvc {
		n, err := strconv.Atoi(r.str("sequence"))
		if err != nil {
			sorted = false
			break
		}
		seqs[i] = n
	}
	if sorted { // OPNsense evaluates its MVC rules by sequence, not in the XML's order
		idx := make([]int, len(mvc))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool { return seqs[idx[a]] < seqs[idx[b]] })
		ordered := make([]*xnode, len(mvc))
		for i, j := range idx {
			ordered[i] = mvc[j]
		}
		mvc = ordered
	}
	for _, r := range mvc {
		if r.str("enabled") != "1" {
			continue
		}
		q := r.str("quick") != "0"
		s.rules = append(s.rules, srule{n: n, descr: r.str("description"), ifaces: splitComma(r.str("interface")), action: r.str("action"), quick: q,
			floating: r.str("floating") == "1" || len(splitComma(r.str("interface"))) > 1 && r.str("floating") != "0", dir: orStr(r.str("direction"), "in"),
			family: orStr(r.str("ipprotocol"), "inet"), proto: strings.ToLower(orStr(r.str("protocol"), "any")),
			src: sendpoint{net: r.str("source_net"), port: r.str("source_port"), not: r.str("source_not") == "1"},
			dst: sendpoint{net: r.str("destination_net"), port: r.str("destination_port"), not: r.str("destination_not") == "1"}})
		n++
	}
	for _, r := range root.path("filter").all("rule") {
		if r.kid("disabled") != nil {
			continue
		}
		s.rules = append(s.rules, srule{n: n, descr: r.str("descr"), ifaces: splitComma(r.str("interface")), action: orStr(r.str("type"), "pass"),
			quick: r.kid("quick") != nil || r.str("floating") != "yes", floating: r.str("floating") == "yes", dir: orStr(r.str("direction"), "in"),
			family: orStr(r.str("ipprotocol"), "inet"), proto: strings.ToLower(orStr(r.str("protocol"), "any")),
			src: legacyEnd(r.kid("source")), dst: legacyEnd(r.kid("destination"))})
		n++
	}
	return s, nil
}

func legacyEnd(n *xnode) sendpoint {
	e := sendpoint{port: n.str("port"), not: n.kid("not") != nil}
	switch {
	case n.kid("any") != nil || n == nil:
		e.net = "any"
	case n.str("network") != "":
		e.net = n.str("network")
	default:
		e.net = n.str("address")
	}
	return e
}

func splitComma(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// spacket is one probe: it enters on the interface key, from src to dst, proto tcp, udp or icmp, to the port (0 for icmp).
type spacket struct {
	iface    string
	src, dst netip.Addr
	proto    string
	port     int
}

// self reports whether a is one of the box's own addresses.
func (s *sense) self(a netip.Addr) bool {
	for _, p := range s.ifaces {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

// netContains decides a network token for an address; ok is false when the evaluator cannot (a host name in an alias, an unknown token).
func (s *sense) netContains(tok string, a netip.Addr, depth int) (in, ok bool) {
	tok = strings.TrimSpace(tok)
	if depth > 8 {
		return false, false
	}
	switch {
	case tok == "" || tok == "any":
		return true, true
	case tok == "(self)" || tok == "self" || tok == "This Firewall":
		return s.self(a), true
	}
	if p, okIf := s.ifaces[tok]; okIf {
		return p.Masked().Contains(a), true
	}
	if strings.HasSuffix(tok, "ip") {
		if p, okIf := s.ifaces[strings.TrimSuffix(tok, "ip")]; okIf {
			return p.Addr() == a, true
		}
	}
	if al, isAl := s.aliases[tok]; isAl {
		if al.typ != "host" && al.typ != "network" {
			return false, false
		}
		for _, it := range al.items {
			in, ok := s.netContains(it, a, depth+1)
			if !ok {
				return false, false
			}
			if in {
				return true, true
			}
		}
		return false, true
	}
	if p, err := netip.ParsePrefix(tok); err == nil {
		return p.Masked().Contains(a), true
	}
	if x, err := netip.ParseAddr(tok); err == nil {
		return x == a, true
	}
	return false, false // a host name or a token the evaluator does not know
}

// portContains decides a port token: a number, a range (a-b or a:b), a port alias (nested allowed); "" is any.
func (s *sense) portContains(tok string, port, depth int) (in, ok bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" || tok == "any" {
		return true, true
	}
	if depth > 8 {
		return false, false
	}
	if al, isAl := s.aliases[tok]; isAl {
		if al.typ != "port" {
			return false, false
		}
		for _, it := range al.items {
			in, ok := s.portContains(it, port, depth+1)
			if !ok {
				return false, false
			}
			if in {
				return true, true
			}
		}
		return false, true
	}
	lo, hi, rng := strings.Cut(strings.ReplaceAll(tok, ":", "-"), "-")
	a, err1 := strconv.Atoi(lo)
	b := a
	var err2 error
	if rng {
		b, err2 = strconv.Atoi(hi)
	}
	if err1 != nil || err2 != nil {
		return false, false
	}
	return port >= a && port <= b, true
}

// matches decides whether a rule matches the packet; ok is false when it cannot be told.
func (s *sense) matches(r srule, p spacket) (m, ok bool) {
	if r.dir != "in" && r.dir != "any" || r.family == "inet6" {
		return false, true
	}
	switch r.proto {
	case "any", "":
	case "tcp/udp":
		if p.proto != "tcp" && p.proto != "udp" {
			return false, true
		}
	default:
		if r.proto != p.proto {
			return false, true
		}
	}
	side := func(e sendpoint, a netip.Addr, port int) (bool, bool) {
		in, ok := s.netContains(e.net, a, 0)
		if !ok {
			return false, false
		}
		if e.not {
			in = !in
		}
		if !in {
			return false, true
		}
		if e.port != "" && p.proto != "icmp" {
			return s.portContains(e.port, port, 0)
		}
		return true, true
	}
	srcIn, ok1 := side(r.src, p.src, 0)
	if r.src.port != "" { // a source port is never probed: such a rule is outside what the replay decides
		return false, false
	}
	dstIn, ok2 := side(r.dst, p.dst, p.port)
	if !ok1 || !ok2 {
		return false, false
	}
	return srcIn && dstIn, true
}

// on reports whether a rule is on the interface key (directly or through a group).
func (s *sense) on(r srule, key string) (direct, group bool) {
	for _, i := range r.ifaces {
		if i == key {
			direct = true
		}
		for _, m := range s.groups[i] {
			if m == key {
				group = true
			}
		}
	}
	return direct, group
}

// decide is pf's verdict for the packet: "pass" or "block" (reject counts as block: neither reaches the destination). deciding is the rule that
// decided (nil for the default); ok is false when a rule that could decide cannot be evaluated.
func (s *sense) decide(p spacket) (verdict string, deciding *srule, ok bool) {
	var floating, groups, own []srule
	for _, r := range s.rules {
		direct, group := s.on(r, p.iface)
		switch {
		case r.floating && (direct || group || len(r.ifaces) == 0):
			floating = append(floating, r)
		case group && !direct:
			groups = append(groups, r)
		case direct:
			own = append(own, r)
		}
	}
	var last *srule
	for _, list := range [][]srule{floating, groups, own} {
		for i := range list {
			r := list[i]
			m, ok := s.matches(r, p)
			if !ok {
				return "", &r, false
			}
			if !m {
				continue
			}
			if r.quick {
				return verdictOf(r.action), &r, true
			}
			last = &r
		}
	}
	if last != nil {
		return verdictOf(last.action), last, true
	}
	return "block", nil, true
}

func verdictOf(action string) string {
	if action == "pass" {
		return "pass"
	}
	return "block"
}

func (r *srule) String() string {
	if r == nil {
		return "the default (block)"
	}
	return fmt.Sprintf("rule %d %q (%s on %s)", r.n, r.descr, r.action, strings.Join(r.ifaces, ","))
}
