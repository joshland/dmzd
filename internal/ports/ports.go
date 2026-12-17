// SPDX-License-Identifier: GPL-2.0-only

// Package ports lists what the configuration opens, per address (R-FW-44, Q-FW-17): a report over the typed model,
// the configured state only. It reads today's keys (services, local_ports, port forwards, pinholes); it renders nothing.
package ports

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const apiPort = 8443 // R-API-8: the dmzd API listener, never from the WAN side

// Row is one open port on one address.
type Row struct {
	Address   string `json:"address"`   // the address it is open on, or "any"
	Interface string `json:"interface"` // the interface it is open on
	Proto     string `json:"proto"`
	Port      string `json:"port"`   // 22, or 5000-5010
	Target    string `json:"target"` // "local" or the address the traffic is translated to
	From      string `json:"from"`   // the allowed sources, or "any"
	Origin    string `json:"origin"` // the configuration key that opened it
}

func rng(lo, hi int64) string {
	if hi == 0 || hi == lo {
		return strconv.FormatInt(lo, 10)
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

func nets(l []netip.Prefix) string {
	if len(l) == 0 {
		return "any"
	}
	s := make([]string, len(l))
	for i, p := range l {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

func addr(l *model.Link) string {
	if l.Addr == nil {
		return "dhcp"
	}
	return l.Addr.Addr.String()
}

// service expands one service name of wan_to_local / lan_to_local into its protocol and port.
func service(s string, outside bool) (proto, port string, ok bool) {
	switch s {
	case "icmp":
		return "icmp", "-", true
	case "ssh":
		return "tcp", "22", true
	case "api":
		return "tcp", strconv.Itoa(apiPort), !outside
	case "dhcp":
		return "udp", "67", true
	case "dns":
		return "tcp+udp", "53", true
	}
	return "", "", false
}

// List is every configured open port, ordered by address, interface, protocol and port.
func List(m *model.Model) []Row {
	var rows []Row
	if m.Wan != nil {
		for _, s := range m.Firewall.WanToLocal {
			if p, port, ok := service(s, true); ok {
				rows = append(rows, Row{addr(&m.Wan.Link), m.Wan.Name, p, port, "local", "any", "firewall.wan_to_local: " + s})
			}
		}
	}
	for _, l := range m.Lans {
		svcs := m.Firewall.LanToLocal
		if l.ToLocal != nil {
			svcs = l.ToLocal
		}
		for _, s := range svcs {
			if p, port, ok := service(s, false); ok {
				rows = append(rows, Row{addr(&l.Link), l.Name, p, port, "local", "any", "firewall.lan_to_local: " + s})
			}
		}
		if m.ServesTime(l) {
			rows = append(rows, Row{addr(&l.Link), l.Name, "udp", "123", "local", nets(m.ClientNets(l)), "time (chrony serves " + l.Zone + ")"})
		}
		for _, lp := range m.Firewall.LocalPorts {
			if len(lp.Zones) > 0 && !contains(lp.Zones, l.Zone) {
				continue
			}
			rows = append(rows, Row{addr(&l.Link), l.Name, lp.Proto, rng(lp.Port, lp.PortHi), "local", nets(lp.From), "firewall.local_ports"})
		}
	}
	for _, pf := range m.Firewall.PortForwards {
		a, wan := "any", ""
		if m.Wan != nil {
			wan = m.Wan.Name
			if pf.WanIP == nil && m.Wan.Addr != nil {
				a = m.Wan.Addr.Addr.String()
			}
		}
		if pf.WanIP != nil {
			a = pf.WanIP.String()
		}
		to := pf.To.String() + ":" + rng(pf.ToPort, pf.FwdHi())
		rows = append(rows, Row{a, wan, pf.Proto, rng(pf.Port, pf.PortHi), to, nets(pf.From), "firewall.port_forwards"})
	}
	for _, e := range m.Firewall.Publish { // R-FW-47
		for _, p := range e.AllPorts() {
			for _, h := range e.Hosts {
				to := fmt.Sprintf("%s -> %s:%d", h.Name, h.To, h.ToPort)
				if p == 80 {
					if h.AcmePort == 0 {
						continue
					}
					to = fmt.Sprintf("%s -> %s:%d (Let's Encrypt checks only)", h.Name, h.To, h.AcmePort)
				}
				rows = append(rows, Row{e.WanIP.String(), m.Wan.Name, "tcp", strconv.FormatInt(p, 10), to, "any", "firewall.publish"})
			}
		}
	}
	for _, ph := range m.Firewall.Inbound {
		for _, r := range ph.Ports {
			from := "any"
			if ph.Src == "wan" {
				from = "wan"
			}
			rows = append(rows, Row{ph.To.String(), "", ph.Proto, rng(r[0], r[1]), "routed", from, "firewall.inbound"})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Interface != b.Interface {
			return a.Interface < b.Interface
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return a.Port < b.Port
	})
	return rows
}

// Filter keeps the rows of one address and/or interface; an empty argument keeps everything.
func Filter(rows []Row, address, iface string) []Row {
	var out []Row
	for _, r := range rows {
		if (address == "" || r.Address == address) && (iface == "" || r.Interface == iface) {
			out = append(out, r)
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
