// SPDX-License-Identifier: GPL-2.0-only

// Package vpnstatus reads the live state of the box's VPN tunnels for GET /v1/vpn/status (R-API-38): each WireGuard tunnel of each VPN namespace
// with its peers (`wg show <tunnel> dump` inside the namespace, as `dmzctl vpn status` reads it, R-CLI-28), and each IPsec tunnel with its SA state
// over VICI (R-IPSEC-16). It reads and changes nothing else.
package vpnstatus

import (
	"context"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
)

// Recent is how long after its latest handshake a WireGuard peer counts as connected: the protocol drops a session after 180 s (the same bound as the
// metrics' dmz_vpn_tunnel_up and `dmzctl status`).
const Recent = 180 * time.Second

// Peer is one WireGuard peer: a road warrior (a device with an address in the tunnel) or a site (a peer with remote networks, R-IPSEC-18).
type Peer struct {
	Name      string `json:"name"`
	Site      bool   `json:"site"`
	Address   string `json:"address"`            // the device's tunnel address, or the site's networks joined by ", "
	Endpoint  string `json:"endpoint,omitempty"` // where it was last seen, else the configured endpoint
	Handshake int64  `json:"handshake"`          // unix time of the latest handshake, 0 for none
	Connected bool   `json:"connected"`          // a handshake within Recent
	RxBytes   int64  `json:"rx_bytes"`
	TxBytes   int64  `json:"tx_bytes"`
}

// IPsec is an IPsec tunnel's SAs: State is up, connecting or down (vici.State); Error says why charon could not be asked, with State empty.
type IPsec struct {
	Peer         string `json:"peer"`
	State        string `json:"state,omitempty"`
	Error        string `json:"error,omitempty"`
	IKESeconds   int64  `json:"ike_seconds,omitempty"`   // since the IKE SA was established
	ChildSeconds int64  `json:"child_seconds,omitempty"` // since the child SA was installed (the last rekey)
	Proposal     string `json:"proposal,omitempty"`
	BytesIn      int64  `json:"bytes_in"`
	BytesOut     int64  `json:"bytes_out"`
}

// Tunnel is one tunnel. Namespace is the VPN namespace it ends in, the name an admin sees for it (Q-WEB-20 point 3: a namespace is a zone); Site is
// true for an IPsec tunnel and for a WireGuard tunnel whose every peer is a site. Running is false when the WireGuard interface could not be read.
type Tunnel struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
	Group      string `json:"group"`
	Kind       string `json:"kind"` // wireguard or ipsec
	Site       bool   `json:"site"`
	Address    string `json:"address,omitempty"`
	ListenPort int64  `json:"listen_port,omitempty"`
	Running    bool   `json:"running"`
	Peers      []Peer `json:"peers"`
	IPsec      *IPsec `json:"ipsec,omitempty"`
}

// View is the answer of GET /v1/vpn/status.
type View struct {
	Tunnels []Tunnel `json:"tunnels"`
}

// livePeer is a peer line of `wg show <if> dump`: public key, preshared key, endpoint, allowed ips, latest handshake, rx, tx, keepalive.
type livePeer struct {
	endpoint  string
	handshake int64
	rx, tx    int64
}

func parseDump(text string) map[string]livePeer {
	out := map[string]livePeer{}
	for i, l := range strings.Split(strings.TrimSpace(text), "\n") {
		f := strings.Split(l, "\t")
		if i == 0 || len(f) < 8 { // line 1 is the interface
			continue
		}
		n := func(s string) int64 { v, _ := strconv.ParseInt(s, 10, 64); return v }
		ep := f[2]
		if ep == "(none)" {
			ep = ""
		}
		out[f[0]] = livePeer{endpoint: ep, handshake: n(f[4]), rx: n(f[5]), tx: n(f[6])}
	}
	return out
}

// Read reads every tunnel of m: WireGuard through run, IPsec through listSAs (called once, and only when there is an IPsec tunnel).
func Read(ctx context.Context, m *model.Model, run apply.Runner, listSAs func() ([]vici.SA, error), now time.Time) View {
	v := View{Tunnels: []Tunnel{}}
	var sas []vici.SA
	var saErr error
	asked := false
	for _, ns := range m.Namespaces {
		for _, t := range ns.Tunnels {
			tv := Tunnel{Name: t.Name, Namespace: ns.Name, Group: ns.Group, Kind: "wireguard", ListenPort: t.ListenPort, Peers: []Peer{}}
			if t.Addr.Addr.IsValid() {
				tv.Address = t.Addr.String()
			}
			r := run.Run(ctx, apply.Cmd{Argv: []string{"ip", "netns", "exec", ns.Name, "wg", "show", t.Name, "dump"}})
			tv.Running = r.OK()
			live := map[string]livePeer{}
			if tv.Running {
				live = parseDump(r.Stdout)
			}
			sites := 0
			for _, p := range t.Peers {
				lp := live[p.PublicKey]
				pv := Peer{Name: p.Name, Site: p.Site(), Endpoint: lp.endpoint, Handshake: lp.handshake, RxBytes: lp.rx, TxBytes: lp.tx}
				if pv.Endpoint == "" && p.Endpoint != nil {
					pv.Endpoint = *p.Endpoint
				}
				pv.Connected = lp.handshake > 0 && now.Sub(time.Unix(lp.handshake, 0)) <= Recent
				if p.IP != nil {
					pv.Address = p.IP.String()
				} else {
					var ps []string
					for _, x := range p.Prefixes {
						ps = append(ps, x.String())
					}
					pv.Address = strings.Join(ps, ", ")
				}
				if pv.Site {
					sites++
				}
				tv.Peers = append(tv.Peers, pv)
			}
			tv.Site = sites > 0 && sites == len(t.Peers)
			v.Tunnels = append(v.Tunnels, tv)
		}
		for _, t := range ns.IPsec {
			if !asked {
				sas, saErr = listSAs()
				asked = true
			}
			tv := Tunnel{Name: t.Name, Namespace: ns.Name, Group: ns.Group, Kind: "ipsec", Site: true, Running: saErr == nil, Peers: []Peer{}, IPsec: &IPsec{}}
			if t.IPsec != nil {
				tv.IPsec.Peer = t.IPsec.Peer
			}
			if saErr != nil {
				tv.IPsec.Error = "charon not reachable: " + saErr.Error()
			} else {
				state, sa, ch := vici.State(sas, t.Name)
				tv.IPsec.State = state
				if sa != nil {
					tv.IPsec.IKESeconds = sa.EstablishedSeconds
					tv.IPsec.Proposal = sa.IKEProposal()
				}
				if ch != nil {
					tv.IPsec.ChildSeconds = ch.InstallSeconds
					tv.IPsec.Proposal = ch.ESPProposal() + " / " + tv.IPsec.Proposal
					tv.IPsec.BytesIn, tv.IPsec.BytesOut = ch.BytesIn, ch.BytesOut
				}
			}
			v.Tunnels = append(v.Tunnels, tv)
		}
	}
	return v
}
