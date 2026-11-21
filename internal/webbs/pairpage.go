// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The pair view of the form (R-WEB-22, R-WEB-23): both nodes set on one page, the peer's own fields under a `p_` prefix, the shared
// fields (the plan, the VRRP block, the zone names) once.

// nodeView is the data of one node's cards.
type nodeView struct {
	N      int
	Pfx    string // "" for this node, "p_" for the peer
	Peer   bool
	Paired bool
	Title  string
	Where  string
	F      Form
	NICs   []NIC
	P      Plan
	Zones  []zoneRow
}

// peerKeys are the fields that belong to one node: the peer's are posted under the `p_` prefix.
var peerKeys = []string{"hostname", "wan_mac", "wan_mac2", "lan_mac", "lan_mac2", "lan_vlan", "ha_mac",
	"zone1_nic", "zone2_nic", "zone1_vlan", "zone2_vlan",
	"wan_address_host", "lan_address_host", "ha_address_host", "lan_v6_address_host",
	"zone1_address_host", "zone2_address_host", "zone1_v6_address_host", "zone2_v6_address_host"}

func init() {
	for _, k := range peerKeys {
		fieldNames = append(fieldNames, "p_"+k)
	}
}

// hostFieldNode is the template function behind a node's typed-octets input: the field and its value carry the node's prefix.
func hostFieldNode(n nodeView, field, base string, cidr bool) hfArg {
	a := hostField(n.P, field, base, cidr)
	a.Name = n.Pfx + field
	a.Val = n.P[n.Pfx+field+"_host"]
	return a
}

func fromWire(w []wireNIC) []NIC {
	out := make([]NIC, 0, len(w))
	for _, x := range w {
		st := "down"
		if x.Carrier {
			st = "up"
		}
		out = append(out, NIC{Name: x.Name, MAC: strings.ToLower(x.MAC), Carrier: x.Carrier, State: st})
	}
	return out
}

func clone(v url.Values) url.Values {
	out := url.Values{}
	for k, x := range v {
		out[k] = append([]string(nil), x...)
	}
	return out
}

// pairForms builds both nodes' forms from one post. The peer's own fields come from the `p_` keys; the roles are opposite; each node's
// peer address (the HA peer, the other node's LAN address) is the other node's own, which the admin does not type.
func pairForms(posted url.Values) (Form, Form) {
	v0, v1 := clone(posted), clone(posted)
	for _, k := range peerKeys {
		if x, ok := posted["p_"+k]; ok {
			v1[k] = append([]string(nil), x...)
		} else {
			delete(v1, k)
		}
	}
	v1.Set("role", "secondary")
	if posted.Get("role") == "secondary" {
		v1.Set("role", "primary")
	}
	v0.Set("ha_peer_host", posted.Get("p_ha_address_host"))
	v0.Set("peer_lan_host", posted.Get("p_lan_address_host"))
	v1.Set("ha_peer_host", posted.Get("ha_address_host"))
	v1.Set("peer_lan_host", posted.Get("lan_address_host"))
	return formFromValues(v0), formFromValues(v1)
}

func addrOf(cidr string) string {
	if p, err := netip.ParsePrefix(cidr); err == nil {
		return p.Addr().String()
	}
	return cidr
}

// crossCheck is what only a pair can get wrong (R-WEB-22): the two nodes alike where they must differ. The shared values are the same by
// construction, since the page asks for them once.
func crossCheck(f0, f1 Form) []string {
	var bad []string
	if f0.Topology == Standalone {
		bad = append(bad, "a pair needs an HA shape: choose static VIP or shared WAN")
	}
	if f0.Hostname != "" && f0.Hostname == f1.Hostname {
		bad = append(bad, "both nodes have the host name "+f0.Hostname)
	}
	same := func(what, a, b string) {
		if a != "" && a != "dhcp" && addrOf(a) == addrOf(b) {
			bad = append(bad, fmt.Sprintf("both nodes have the same %s address, %s", what, addrOf(a)))
		}
	}
	same("WAN", f0.WANAddress, f1.WANAddress)
	same("LAN", f0.LANAddress, f1.LANAddress)
	same("HA link", f0.HAAddr, f1.HAAddr)
	same("LAN IPv6", f0.LANv6Address, f1.LANv6Address)
	for i := range f0.Zones {
		if i < len(f1.Zones) {
			same("zone "+strconv.Itoa(i+2), f0.Zones[i].Address, f1.Zones[i].Address)
			same("zone "+strconv.Itoa(i+2)+" IPv6", f0.Zones[i].V6Addr, f1.Zones[i].V6Addr)
		}
	}
	for what, v := range map[string]string{"shared WAN": f0.VIPWAN, "shared LAN": f0.VIPLAN, "shared LAN IPv6": f0.VIPLAN6} {
		for _, own := range []string{f0.WANAddress, f1.WANAddress, f0.LANAddress, f1.LANAddress, f0.LANv6Address, f1.LANv6Address} {
			if v != "" && own != "" && own != "dhcp" && addrOf(v) == addrOf(own) {
				bad = append(bad, fmt.Sprintf("the %s address %s is also a node's own address", what, addrOf(v)))
			}
		}
	}
	return bad
}

// pairedDefaults are the values the form starts with once a peer is paired: an HA pair, the peer named as it announced itself.
func pairedDefaults(l *Link) url.Values {
	v := url.Values{}
	for k, x := range map[string]string{
		"topology": VIPHA, "role": "primary", "wan_name": "wan0", "lan_name": "lan0", "ha_name": "ha0", "vrid": "10",
		"dhcp": "on", "lan_dns": "on", "wan_mode": "static", "v6_mode": "off", "wan_v6_mode": "slaac",
		"lan_base": "10.10.0.0/24", "ha_base": "192.168.255.0/30", "dhcp_from_host": "100", "dhcp_to_host": "199", "vip_lan_host": "254", "vip_wan_host": "3",
		"lan_address_host": "2", "p_lan_address_host": "3", "ha_address_host": "1", "p_ha_address_host": "2",
		"wan_address_host": "2", "p_wan_address_host": "4", "lan_v6_address_host": "2", "p_lan_v6_address_host": "3", "vip_lan6_host": "1",
		"p_hostname": l.Info.Name + "-peer",
	} {
		v.Set(k, x)
	}
	return v
}

// formView is the page's data for a post (nil: the first visit). With a peer paired it builds both nodes.
func (s *Server) formView(posted url.Values) view {
	var link *Link
	if s.pair != nil {
		link = s.pair.Link()
	}
	nics := s.nicsNow()
	var v view
	switch {
	case link == nil && posted == nil:
		v = view{F: defaultForm(), P: defaultPlan()}
	case link == nil:
		v = view{F: formFromValues(posted), P: planOf(posted), Hidden: hiddenFrom(posted)}
	default:
		if posted == nil {
			posted = pairedDefaults(link)
		}
		f0, f1 := pairForms(posted)
		v = view{F: f0, P: planOf(posted), Hidden: hiddenFrom(posted), Paired: true, PeerName: link.Info.Name, PeerWhere: link.Addr, PeerForm: f1}
		v.Node1 = nodeView{N: 1, Pfx: "p_", Peer: true, Paired: true, Title: link.Info.Name + " · the peer", Where: link.Addr, F: f1,
			NICs: fromWire(link.Info.NICs), P: v.P, Zones: zoneRowsOf(f1.Zones)}
	}
	v.NICs, v.Zones = nics, zoneRowsOf(v.F.Zones)
	v.Expect = s.expect(StepDevice) // R-WEB-54
	v.Can = s.TargetCan()           // R-WEB-57
	v.Node0 = nodeView{N: 0, Paired: v.Paired, Title: "this node", Where: "this machine", F: v.F, NICs: nics, P: v.P, Zones: v.Zones}
	if s.pair != nil {
		v.PairOn = !s.pair.Off() && s.PairError() == nil
		if by := s.pair.PairedBy(); by != nil {
			v.PairedBy = by.Name
		}
	}
	return v
}

// check drafts what the view holds: one file, or two for a pair. It fills the messages and the YAML of the view and says whether the
// draft is whole.
func (s *Server) check(v *view) (b0, b1 []byte, err error) {
	b0, m0, err := Draft(v.F)
	if err != nil {
		return nil, nil, err
	}
	v.Messages, v.YAML = append(v.Messages, m0...), string(b0)
	ok := len(m0) == 0 && b0 != nil
	if v.Paired {
		var m1 []string
		b1, m1, err = Draft(v.PeerForm)
		if err != nil {
			return nil, nil, err
		}
		name := v.PeerName
		for _, m := range m1 {
			v.Messages = append(v.Messages, name+": "+m)
		}
		if len(m0) > 0 {
			for i := range v.Messages[:len(m0)] {
				v.Messages[i] = "this node: " + v.Messages[i]
			}
		}
		cross := crossCheck(v.F, v.PeerForm)
		v.Messages = append(v.Messages, cross...)
		v.PeerYAML = string(b1)
		ok = ok && len(m1) == 0 && b1 != nil && len(cross) == 0
	}
	v.Valid = ok
	return b0, b1, nil
}

// ---- the pairing pages

type pairPage struct {
	Addrs    []string
	Code     string
	Found    []Peer
	Msg      string
	Left     int
	Off      bool
	PairErr  string
	Linked   string
	Searched bool
}

func (s *Server) pairData() pairPage {
	d := pairPage{Addrs: s.pair.Addrs(), Code: s.pair.Code(), Off: s.pair.Off(), Found: s.pair.Found()}
	if err := s.PairError(); err != nil {
		d.PairErr = err.Error()
	}
	if l := s.pair.Link(); l != nil {
		d.Linked = l.Info.Name
	}
	return d
}

// postPairRecheck is Check again (R-WEB-25): a new try of the pairing channel now, then back to the page.
func (s *Server) postPairRecheck(w http.ResponseWriter, r *http.Request) {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
	time.Sleep(300 * time.Millisecond) // the try is quick; the page then shows its result
	http.Redirect(w, r, "/pair", http.StatusSeeOther)
}

func (s *Server) getPair(w http.ResponseWriter, r *http.Request) {
	if s.pair == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "pair", s.pairData())
}

func (s *Server) postPairSearch(w http.ResponseWriter, r *http.Request) {
	if s.pair == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	found, err := s.pair.Search(ctx)
	d := s.pairData()
	d.Searched = true
	d.Found = found
	if err != nil {
		d.Msg = err.Error()
	} else if len(found) == 0 {
		d.Msg = "No other dmzd-webbs answered on this link. Start it on the other node, on the same network, and search again."
	}
	s.render(w, "pair", d)
}

func (s *Server) postPairConnect(w http.ResponseWriter, r *http.Request) {
	if s.pair == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !s.readForm(w, r, "/pair", "Back to the pairing") {
		return
	}
	idx, _ := strconv.Atoi(r.PostForm.Get("peer"))
	found := s.pair.Found()
	if idx < 0 || idx >= len(found) {
		d := s.pairData()
		d.Msg = "Choose the peer from the list (search again if it is not there)."
		s.render(w, "pair", d)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if _, err := s.pair.ConnectPeer(ctx, found[idx], r.PostForm.Get("code")); err != nil {
		d := s.pairData()
		d.Msg = err.Error()
		s.render(w, "pair", d)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// Search looks for peers on the link and remembers the answer: the page and the console pair only with a peer that answered.
func (p *Pairing) Search(ctx context.Context) ([]Peer, error) {
	found, err := p.Discover(ctx, 2*time.Second)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.found = found
	p.mu.Unlock()
	return found, nil
}

// Found is the peers the last search found.
func (p *Pairing) Found() []Peer {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Peer(nil), p.found...)
}

// ConnectPeer pairs with a peer the search found. The certificate the pairing is made on must be the one the peer announced.
func (p *Pairing) ConnectPeer(ctx context.Context, peer Peer, code string) (*Link, error) {
	a := p.srv.opt.Activity // the code typed is never logged (R-WEB-41)
	a.Event("pair-started", "peer", peer.Name, "fp", ShortFP(peer.FP))
	l, err := p.Connect(ctx, peer.Addr, code)
	if err != nil {
		a.Event("pair-ended", "peer", peer.Name, "outcome", "failed", "error", err.Error())
		return nil, err
	}
	if peer.FP != "" && peer.FP != l.PinFP {
		p.mu.Lock()
		p.link = nil
		p.mu.Unlock()
		a.Event("pair-ended", "peer", peer.Name, "outcome", "failed", "error", "certificate is not the one announced")
		return nil, fmt.Errorf("the certificate of %s is not the one it announced: not paired", peer.Name)
	}
	if l.Info.Name == "" {
		l.Info.Name = peer.Name
	}
	a.Event("pair-ended", "peer", l.Info.Name, "outcome", "paired", "fp", ShortFP(l.PinFP))
	return l, nil
}
