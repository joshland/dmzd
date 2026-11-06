// SPDX-License-Identifier: GPL-2.0-only

package diagram

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Grid rows, in top-to-bottom order. Rows are logical; place packs them into the physical grid.
const (
	rowEdge   = iota // internet and the tunnel broker
	rowFw            // the firewalls, the HA link and its peer
	rowLan           // LAN zones, VPN tunnels, OSPF and BIRD
	rowRemote        // VPN peers and the remote route destinations
)

// maxCols is the widest grid the schema allows.
const maxCols = 12

// Box geometry, in pixels: the bold label takes about 7px a character, the 6px sublabel about 3.6px; boxes are at least 120 by 60.
const (
	sublabelPx = 3.6
	labelPx    = 7.0
	padPx      = 24
	minBoxW    = 120
	minBoxH    = 60
	// Label offsets (labelDy) keep an edge's label clear of the boxes: beside a horizontal edge, and below a vertical one.
	labelDyRow  = 61
	labelDyCell = 24
)

// FromModel builds the architecture diagram of a resolved model (R-AI-6). Every value comes from the typed model: nothing of
// the raw document is read, and no `*_file` path, password, key or endpoint is copied.
func FromModel(m *model.Model) *Architecture {
	b := &builder{m: m, ids: map[string]bool{}, zones: map[string]string{}}
	b.internet()
	b.firewalls()
	b.broker()
	b.lans()
	b.vpn()
	b.routing()
	b.portForwards()
	b.snat()
	return b.finish()
}

// Marshal is the JSON text of the diagram: two-space indent, HTML characters unescaped, one trailing newline.
func Marshal(a *Architecture) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(a); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Output is the file name Archify renders the diagram to: the sanitised hostname and .architecture.html.
func Output(m *model.Model) string { return ident(hostname(m)) + ".architecture.html" }

type pending struct {
	c   Component
	row int
}

type builder struct {
	m      *model.Model
	ids    map[string]bool
	nodes  []pending
	conns  []Connection
	bounds []Boundary
	// zones maps a LAN zone name to its component id. self is this node's id; fw holds this node's and, under HA, its peer's.
	zones    map[string]string
	inet     string
	self     string
	fw       []string
	lanGroup []string
	vpnGroup []string
}

func hostname(m *model.Model) string {
	if m.Hostname == "" {
		return "fw"
	}
	return m.Hostname
}

// ident makes an Archify id: ASCII letters, digits, '-' and '_', starting with a letter.
func ident(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('-')
		}
	}
	out := sb.String()
	if out == "" || !unicode.IsLetter(rune(out[0])) {
		out = "n" + out
	}
	return out
}

// id is a unique id from base: the base sanitised, then -2, -3 and so on on a collision.
func (b *builder) id(base string) string {
	base = ident(base)
	id := base
	for n := 2; b.ids[id]; n++ {
		id = base + "-" + strconv.Itoa(n)
	}
	b.ids[id] = true
	return id
}

func (b *builder) node(row int, c Component) string {
	c.ID = b.id(c.ID)
	b.nodes = append(b.nodes, pending{c: c, row: row})
	return c.ID
}

// conn adds an edge. A labelled edge gets its label moved down beside the line, clear of the nodes at either end.
func (b *builder) conn(from, to, label, variant string) {
	b.conns = append(b.conns, Connection{ID: "c" + strconv.Itoa(len(b.conns)+1), From: from, To: to, Label: label, Variant: variant})
}

func (b *builder) internet() {
	b.inet = b.node(rowEdge, Component{ID: "internet", Type: TypeExternal, Label: "Internet"})
}

// wanText is the WAN interface with its address, or DHCP when it has none.
func wanText(w *model.Wan) string {
	switch {
	case w.Addr != nil:
		return w.Name + " " + w.Addr.String()
	case w.DHCP:
		return w.Name + " DHCP"
	}
	return w.Name
}

func (b *builder) firewalls() {
	m := b.m
	role := ""
	if m.Ha != nil {
		role = m.Ha.Role
	}
	b.self = b.node(rowFw, Component{ID: hostname(m), Type: TypeSecurity, Label: hostname(m), Sublabel: wanText(m.Wan), Tag: role})
	b.fw = []string{b.self}
	wanLabel := wanText(m.Wan)
	if m.Ha != nil && m.Ha.VipWan != nil {
		wanLabel = m.Wan.Name + " VIP " + m.Ha.VipWan.String()
	}
	b.conn(b.inet, b.self, wanLabel, VariantEmphasis)
	if m.Ha == nil {
		return
	}
	peerRole := "secondary"
	if m.Ha.IsPrimary() {
		peerRole = "primary"
	}
	link := b.node(rowFw, Component{ID: "ha-link", Type: TypeMessageBus, Label: "HA link",
		Sublabel: fmt.Sprintf("%s · vrid %d", m.Ha.Link.Name, m.Ha.Vrid)})
	peer := b.node(rowFw, Component{ID: "ha-peer", Type: TypeSecurity, Label: "HA peer", Sublabel: m.Ha.Peer.String(), Tag: peerRole})
	b.fw = append(b.fw, peer)
	b.conn(b.self, link, "VRRP", VariantDashed)
	b.conn(link, peer, "VRRP", VariantDashed)
	b.conn(b.inet, peer, "", VariantDefault) // the standby WAN is in the Services card (HA)
	b.bounds = append(b.bounds, Boundary{Kind: KindSecurityGroup, Label: "HA pair", Wraps: []string{b.self, link, peer}})
}

func (b *builder) broker() {
	w := b.m.Wan
	if w.IPv6 == nil || w.IPv6.Mode != "tunnel" || w.IPv6.Tunnel == nil {
		return
	}
	t := w.IPv6.Tunnel
	id := b.node(rowEdge, Component{ID: "tunnel-broker", Type: TypeCloud, Label: "IPv6 tunnel broker",
		Sublabel: t.Type + " " + t.Server.String()})
	b.conn(b.inet, id, "IPv6 via broker", VariantDefault)
	for _, f := range b.fw {
		b.conn(f, id, "", VariantDashed) // the tunnel is in the Addressing and Services cards
	}
}

// lanLabel is the zone's interface name, with the shared address under HA.
func lanLabel(l *model.Lan) string {
	if l.Vip != nil {
		return l.Name + " · VIP " + l.Vip.String()
	}
	return l.Name
}

// dhcpText is the DHCP part of a zone's sublabel.
func dhcpText(l *model.Lan) string {
	switch {
	case l.Dhcp.Enabled && l.Dhcp.Range != nil:
		return "DHCP " + l.Dhcp.Range.Lo.String() + "-" + l.Dhcp.Range.Hi.String()
	case l.Dhcp.Enabled:
		return "DHCP on"
	}
	return "DHCP off"
}

func (b *builder) lans() {
	for _, l := range b.m.Lans {
		sub := ""
		if l.Addr != nil {
			sub = l.Addr.Net.String() // DHCP and DNS state are in the Services card
		}
		id := b.node(rowLan, Component{ID: "lan-" + l.Zone, Type: TypeBackend, Label: "LAN " + l.Zone, Sublabel: sub})
		b.zones[l.Zone] = id
		b.lanGroup = append(b.lanGroup, id)
		for _, f := range b.fw {
			b.conn(f, id, lanLabel(l), VariantDefault)
		}
	}
	if len(b.lanGroup) > 0 {
		b.bounds = append(b.bounds, Boundary{Kind: KindRegion, Label: "LAN zones", Wraps: b.lanGroup})
	}
}

// zoneOf is the component of the LAN zone whose networks hold addr, or this node when no zone does.
func (b *builder) zoneOf(addr netip.Addr) string {
	for _, l := range b.m.Lans {
		if containsAddr(l.Networks(), addr) {
			return b.zones[l.Zone]
		}
	}
	return b.self
}

func containsAddr(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// vpn adds the WireGuard tunnels and their peers. Peer keys and endpoints are never copied: they are not diagram facts.
func (b *builder) vpn() {
	for _, t := range b.m.Tunnels() {
		tag := ""
		if t.Isolated {
			tag = "isolated"
		}
		tid := b.node(rowLan, Component{ID: "vpn-" + t.Name, Type: TypeSecurity, Label: "WireGuard " + t.Name,
			Sublabel: fmt.Sprintf("listen %d · %s", t.ListenPort, t.Addr.String()), Tag: tag})
		b.vpnGroup = append(b.vpnGroup, tid)
		for _, f := range b.fw {
			b.conn(f, tid, fmt.Sprintf("UDP :%d", t.ListenPort), VariantDefault)
		}
		for _, p := range t.Peers {
			var parts []string
			if p.IP != nil {
				parts = append(parts, "tunnel "+p.IP.String())
			}
			if p.Site() {
				parts = append(parts, "remote "+joinPrefixes(p.Prefixes))
			}
			pid := b.node(rowRemote, Component{ID: "vpn-" + t.Name + "-" + p.Name, Type: TypeExternal, Label: "peer " + p.Name,
				Sublabel: strings.Join(parts, " · ")})
			b.vpnGroup = append(b.vpnGroup, pid)
			b.conn(tid, pid, "wg peer", VariantDefault)
		}
	}
	if len(b.vpnGroup) > 0 {
		b.bounds = append(b.bounds, Boundary{Kind: KindRegion, Label: "VPN", Wraps: b.vpnGroup})
	}
}

func joinPrefixes(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

// routing adds the static route destinations (R-RT-1), the OSPF node (R-RTG-2) and the BIRD node.
func (b *builder) routing() {
	m := b.m
	for _, r := range m.Routes {
		src := b.zones[r.Zone]
		if src == "" {
			src = b.self
		}
		sub := "zone " + r.Zone
		if r.Metric != 0 {
			sub += " · metric " + strconv.FormatInt(r.Metric, 10)
		}
		rid := b.node(rowRemote, Component{ID: "route-" + r.Name, Type: TypeExternal,
			Label: fmt.Sprintf("remote %s via %s", r.To, r.Via), Sublabel: sub})
		b.conn(src, rid, "static", VariantDefault)
	}
	if m.Routing != nil && m.Routing.OSPF != nil {
		o := m.Routing.OSPF
		var areas []string
		for _, a := range o.Areas {
			areas = append(areas, a.ID)
		}
		oid := b.node(rowLan, Component{ID: "ospf", Type: TypeSecurity, Label: fmt.Sprintf("OSPF v%d", o.Version),
			Sublabel: "router-id " + m.Routing.RouterID.String() + " · areas " + strings.Join(areas, ", ")})
		b.conn(b.self, oid, "OSPF area "+strings.Join(areas, ", "), VariantDefault)
	}
	if m.Bird != nil {
		sub := "router-id " + m.Bird.RouterID.String()
		if m.Bird.LocalASN != nil {
			sub += " · AS " + strconv.FormatInt(*m.Bird.LocalASN, 10)
		}
		bid := b.node(rowLan, Component{ID: "bird", Type: TypeSecurity, Label: "BIRD", Sublabel: sub})
		b.conn(b.self, bid, "BGP", VariantDefault)
	}
}

func (b *builder) portForwards() {
	for _, pf := range b.m.Firewall.PortForwards {
		b.conn(b.inet, b.self, dnatLabel(pf), VariantDefault)
	}
}

// dnatLabel is `DNAT :443 -> 10.20.0.10`; the proto is named when it is not tcp, the WAN address when pinned, the target port
// when it differs, and the sources when restricted.
func dnatLabel(pf model.PortForward) string {
	s := "DNAT "
	if pf.Proto != "" && pf.Proto != "tcp" {
		s += pf.Proto + " "
	}
	port := strconv.FormatInt(pf.Port, 10)
	if pf.PortHi != 0 {
		port += "-" + strconv.FormatInt(pf.PortHi, 10)
	}
	s += ":" + port
	if pf.WanIP != nil {
		s += " on " + pf.WanIP.String()
	}
	s += " -> " + pf.To.String()
	if pf.ToPort != pf.Port || pf.PortHi != 0 {
		to := strconv.FormatInt(pf.ToPort, 10)
		if pf.PortHi != 0 {
			to += "-" + strconv.FormatInt(pf.FwdHi(), 10)
		}
		s += ":" + to
	}
	if len(pf.From) > 0 {
		s += " from " + joinPrefixes(pf.From)
	}
	return s
}

// snat adds one edge per source pin (R-NAT-2), from the zone that holds the source to the internet.
func (b *builder) snat() {
	for _, p := range b.m.Firewall.Snat {
		b.conn(b.zoneOf(p.Src.Addr()), b.inet, "SNAT "+p.Src.String()+" -> "+p.WanIP.String(), VariantDefault)
	}
}

func (b *builder) finish() *Architecture {
	comps, cols := b.place()
	for i := range comps {
		comps[i].Size = boxSize(comps[i])
	}
	placeLabels(b.conns, comps)
	a := &Architecture{
		SchemaVersion: 1,
		DiagramType:   "architecture",
		Meta: Meta{Title: hostname(b.m), Subtitle: b.topology(), Output: Output(b.m), Animation: "trace",
			VisualPreset: "signal-flow"},
		Layout:      Layout{Mode: "grid", Cols: cols},
		Components:  comps,
		Boundaries:  b.bounds,
		Connections: b.conns,
		Cards:       b.cards(),
	}
	if a.Boundaries == nil {
		a.Boundaries = []Boundary{}
	}
	if a.Connections == nil {
		a.Connections = []Connection{}
	}
	return a
}

// boxSize is the component's box: its width follows the longer of label and sublabel.
func boxSize(c Component) []int {
	w := float64(utf8.RuneCountInString(c.Label)) * labelPx
	if k := float64(utf8.RuneCountInString(c.Sublabel)) * sublabelPx; k > w {
		w = k
	}
	return []int{max(minBoxW, int(math.Ceil(w))+padPx), minBoxH}
}

// placeLabels sets labelDy on every labelled connection from the rows of its ends.
func placeLabels(conns []Connection, comps []Component) {
	row := map[string]int{}
	for _, c := range comps {
		row[c.ID] = c.Row
	}
	for i := range conns {
		if conns[i].Label == "" {
			continue
		}
		if row[conns[i].From] == row[conns[i].To] {
			conns[i].LabelDy = labelDyRow
		} else {
			conns[i].LabelDy = labelDyCell
		}
	}
}

// topology is the subtitle: single, vip-ha or shared-ha.
func (b *builder) topology() string {
	switch {
	case b.m.Ha == nil:
		return "single"
	case b.m.Ha.Shared != nil:
		return "shared-ha"
	}
	return "vip-ha"
}

// place packs the logical rows into the grid: cols is the widest row (at most maxCols), a row wider than that wraps onto the
// next grid row, and the grid rows are numbered from 0 without gaps.
func (b *builder) place() ([]Component, int) {
	groups := map[int][]int{}
	var rows []int
	for i, p := range b.nodes {
		if _, ok := groups[p.row]; !ok {
			rows = append(rows, p.row)
		}
		groups[p.row] = append(groups[p.row], i)
	}
	sort.Ints(rows)
	cols := 1
	for _, r := range rows {
		cols = max(cols, len(groups[r]))
	}
	cols = min(cols, maxCols)
	out := make([]Component, len(b.nodes))
	phys := 0
	for _, r := range rows {
		idx := groups[r]
		for start := 0; start < len(idx); start += cols {
			end := min(start+cols, len(idx))
			for col, i := range idx[start:end] {
				c := b.nodes[i].c
				c.Row, c.Col = phys, col
				out[i] = c
			}
			phys++
		}
	}
	return out, cols
}
