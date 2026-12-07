// SPDX-License-Identifier: GPL-2.0-only

package vici

import (
	"sort"
	"strings"
	"time"
)

// Child is one child SA (the ESP SA of a tunnel) as `list-sas` reports it (R-IPSEC-16).
type Child struct {
	Name, UniqueID, State, Protocol, Mode string
	Encr, Integ                           string
	BytesIn, BytesOut                     int64
	PacketsIn, PacketsOut                 int64
	InstallSeconds                        int64 // seconds since the SA was installed
	RekeySeconds                          int64 // seconds until the rekey; 0 when none is planned
}

// SA is one IKE SA with its child SAs.
type SA struct {
	Connection, UniqueID, State, LocalHost, RemoteHost string
	Encr, Integ, PRF, DH                               string
	EstablishedSeconds                                 int64
	RekeySeconds                                       int64
	Children                                           []Child
}

// proposal is the one line that names the negotiated algorithms: aes256gcm16-prfsha384-ecp384, or aes256-sha384 for ESP.
func join(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "-")
}

// IKEProposal is the negotiated IKE suite (R-IPSEC-16).
func (s SA) IKEProposal() string {
	prf := ""
	if s.PRF != "" {
		prf = "prf" + strings.TrimPrefix(strings.ToLower(s.PRF), "hmac_")
	}
	return join(s.Encr, s.Integ, prf, s.DH)
}

// ESPProposal is the negotiated ESP suite of a child.
func (c Child) ESPProposal() string { return join(c.Encr, c.Integ) }

// FromEvents turns the `list-sa` events into SAs, ordered by connection name.
func FromEvents(events []*Node) []SA {
	var out []SA
	for _, e := range events {
		for _, conn := range e.Sections {
			sa := SA{
				Connection: conn.Name, UniqueID: conn.Values["uniqueid"], State: conn.Values["state"],
				LocalHost: conn.Values["local-host"], RemoteHost: conn.Values["remote-host"],
				Encr: conn.Values["encr-alg"], Integ: conn.Values["integ-alg"], PRF: conn.Values["prf-alg"], DH: conn.Values["dh-group"],
				EstablishedSeconds: conn.Int("established"), RekeySeconds: conn.Int("rekey-time"),
			}
			if cs := conn.Section("child-sas"); cs != nil {
				for _, c := range cs.Sections {
					sa.Children = append(sa.Children, Child{
						Name: c.Values["name"], UniqueID: c.Values["uniqueid"], State: c.Values["state"], Protocol: c.Values["protocol"], Mode: c.Values["mode"],
						Encr: c.Values["encr-alg"], Integ: c.Values["integ-alg"],
						BytesIn: c.Int("bytes-in"), BytesOut: c.Int("bytes-out"), PacketsIn: c.Int("packets-in"), PacketsOut: c.Int("packets-out"),
						InstallSeconds: c.Int("install-time"), RekeySeconds: c.Int("rekey-time"),
					})
				}
			}
			out = append(out, sa)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Connection < out[j].Connection })
	return out
}

// ListSAs reads every IKE SA of charon at the socket.
func ListSAs(socket string, timeout time.Duration) ([]SA, error) {
	c, err := Dial(socket, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	ev, err := c.Stream("list-sas", "list-sa")
	if err != nil {
		return nil, err
	}
	return FromEvents(ev), nil
}

// Tunnel states (R-IPSEC-16).
const (
	Up         = "up"
	Connecting = "connecting"
	Down       = "down"
)

// State is the state of the tunnel named name (the connection and its child have that name): up when the IKE SA is established and the child SA installed,
// connecting when charon has an IKE SA or a child that is not both, down when it has none. The child is the one returned, nil when absent.
func State(sas []SA, name string) (string, *SA, *Child) {
	for i := range sas {
		sa := &sas[i]
		if sa.Connection != name {
			continue
		}
		for j := range sa.Children {
			c := &sa.Children[j]
			if c.Name == name && c.State == "INSTALLED" && sa.State == "ESTABLISHED" {
				return Up, sa, c
			}
		}
		return Connecting, sa, nil
	}
	return Down, nil, nil
}
