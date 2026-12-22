// SPDX-License-Identifier: GPL-2.0-only

// Package wgdump reads `wg show <if> dump` and `wg show all dump`: the one parser of `dmzctl vpn status` (R-CLI-12), the metrics (R-MET-1) and
// GET /v1/vpn/status (R-API-38). It never keeps the interface's private key or a peer's preshared key: a reader gets the public key, the endpoint,
// the allowed IPs, the latest handshake and the byte counters.
package wgdump

import (
	"strconv"
	"strings"
)

// Iface is the interface line: its public key and listen port.
type Iface struct {
	Name       string // with `all`; "" for a single interface's dump
	PublicKey  string
	ListenPort string
}

// Peer is one peer line.
type Peer struct {
	Iface      string // with `all`; "" for a single interface's dump
	PublicKey  string
	Endpoint   string // "" for (none)
	AllowedIPs string // comma separated, as wg prints them
	Handshake  int64  // unix seconds, 0 for none
	Rx, Tx     int64
}

func num(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func lines(text string) [][]string {
	var out [][]string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, strings.Split(strings.TrimRight(l, "\r"), "\t"))
		}
	}
	return out
}

func peer(iface string, f []string) Peer {
	ep := f[2]
	if ep == "(none)" {
		ep = ""
	}
	return Peer{Iface: iface, PublicKey: f[0], Endpoint: ep, AllowedIPs: f[3], Handshake: num(f[4]), Rx: num(f[5]), Tx: num(f[6])}
}

// Parse reads `wg show <if> dump`: line 1 is the interface (private key, public key, listen port, fwmark), each further line with at least 8
// fields a peer (public key, preshared key, endpoint, allowed ips, handshake, rx, tx, keepalive).
func Parse(text string) (Iface, []Peer) {
	ls := lines(text)
	var ifc Iface
	if len(ls) == 0 {
		return ifc, nil
	}
	if f := ls[0]; len(f) > 2 {
		ifc.PublicKey, ifc.ListenPort = f[1], f[2]
	} else if len(f) > 1 {
		ifc.PublicKey = f[1]
	}
	var peers []Peer
	for _, f := range ls[1:] {
		if len(f) >= 8 {
			peers = append(peers, peer("", f))
		}
	}
	return ifc, peers
}

// ParseAll reads `wg show all dump`: every line starts with the interface's name; an interface line has 5 fields, a peer line 9.
func ParseAll(text string) []Peer {
	var peers []Peer
	for _, f := range lines(text) {
		if len(f) >= 9 {
			peers = append(peers, peer(f[0], f[1:]))
		}
	}
	return peers
}
