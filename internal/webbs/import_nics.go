// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"net/http"
	"os"
)

// importNICRoot is where the interfaces are read from; tests point it at a fake tree.
var importNICRoot = "/sys/class/net"

type importNIC struct {
	Name    string   `json:"name"`
	MAC     string   `json:"mac"`
	Carrier bool     `json:"carrier"`
	State   string   `json:"state,omitempty"`
	IPv4    []string `json:"ipv4,omitempty"`
}

type importHost struct {
	Name string      `json:"name"`
	NICs []importNIC `json:"nics"`
}

type importNICsReply struct {
	Self        importHost  `json:"self"`
	Peer        *importHost `json:"peer"`
	Workstation bool        `json:"workstation,omitempty"` // R-WEB-30, R-WEB-70: this machine is not the device, so Self lists none of its NICs
}

// getImportNICs answers the import page with this machine's interfaces and MACs, and the paired peer's when there is one (R-WEB-30): what a backup does not
// hold and the converter needs. Only what the kernel shows (names, MACs, link, IPv4 addresses), behind the login; the page asks for it with a GET.
func (s *Server) getImportNICs(w http.ResponseWriter, r *http.Request) {
	host, _ := os.Hostname()
	reply := importNICsReply{Self: importHost{Name: cleanName(host), NICs: []importNIC{}}}
	reply.Workstation = s.opt.Workstation
	if nics, err := ListNICs(importNICRoot); err == nil && !s.opt.Workstation { // the workstation's own MACs would bind the device's zones to NICs it does not have
		for _, n := range nics {
			reply.Self.NICs = append(reply.Self.NICs, importNIC{Name: n.Name, MAC: n.MAC, Carrier: n.Carrier, State: n.State, IPv4: IPv4Addrs(n.Name)})
		}
	}
	if s.pair != nil {
		if l := s.pair.Link(); l != nil {
			if in, err := l.Refresh(); err == nil { // a cable may have been plugged in since the pairing; the pairing's own copy is the fallback
				l.Info = in
			}
			peer := importHost{Name: cleanName(l.Info.Name), NICs: []importNIC{}}
			for _, n := range l.Info.NICs {
				peer.NICs = append(peer.NICs, importNIC{Name: n.Name, MAC: n.MAC, Carrier: n.Carrier})
			}
			reply.Peer = &peer
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}
