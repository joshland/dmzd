// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/netip"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// R-WEB-47: step 1 does not complete for a pair without an HA link. R-WEB-51: the findings in the walk and the review, and the named overrides.

// HALinkMissing says why a device description cannot complete step 1: a pair (ha.enabled) whose HA interface is neither a NIC (match.mac) nor a VLAN link
// (R-WEB-47, Q-WEB-5). The texts are the files of the node and of the peer; "" means each is fine (a standalone box has no HA link to need).
func HALinkMissing(files ...[]byte) string {
	for _, b := range files {
		if len(b) == 0 {
			continue
		}
		var doc map[string]any
		if yaml.Unmarshal(b, &doc) != nil {
			continue
		}
		ha := asMap(doc["ha"])
		if ha == nil {
			continue
		}
		if on, _ := ha["enabled"].(bool); !on {
			continue
		}
		hi := asMap(ha["interface"])
		link, _ := hi["link"].(string)
		mac, _ := asMap(hi["match"])["mac"].(string)
		if link == "" && mac == "" {
			return "A pair needs an HA link between the two nodes: a NIC of its own, or a VLAN on the LAN NIC (a box with two NICs). Choose one under \"HA link\"; step 1 is not complete without it."
		}
	}
	return ""
}

type kindView struct {
	Name string
	On   bool
}

// checksView is what the walk and the review show of R-WEB-51.
type checksView struct {
	All   []Finding
	Kinds []kindView // the overrides that have something to override
	Used  []string   // the overrides ticked and in use, shown in the review
	Back  string     // where the override form returns to
}

// findings runs both checks on this node's file and the peer's. The ping goes through the server's Pinger; with none, one warning says it was not done.
func (s *Server) findings() []Finding {
	s.mu.Lock()
	texts := []string{s.edit.YAML, s.edit.Peer}
	s.mu.Unlock()
	var out []Finding
	var addrs []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, t := range texts {
		if strings.TrimSpace(t) == "" {
			continue
		}
		out = append(out, DHCPOverlap(t)...)
		for _, a := range PlannedAddresses(t) {
			if !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
	}
	return append(out, AddressInUse(addrs, s.opt.Pinger)...)
}

func (s *Server) checksView(back string) *checksView {
	v := &checksView{All: s.findings(), Back: back}
	have := map[string]bool{}
	for _, f := range v.All {
		if !f.Warning {
			have[f.Kind] = true
		}
	}
	for _, k := range OverrideKinds {
		on := s.flow.Overridden(k)
		if have[k] || on {
			v.Kinds = append(v.Kinds, kindView{k, on})
		}
		if on && have[k] {
			v.Used = append(v.Used, "override: "+k)
		}
	}
	return v
}

// postOverride sets the overrides of R-WEB-51 from the checkboxes of the page. Each change is logged (name and addresses, never contents).
func (s *Server) postOverride(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/review", "Back to the review") {
		return
	}
	back := r.PostForm.Get("back")
	if back != "/review" && !strings.HasPrefix(back, "/walk") {
		back = "/review"
	}
	ticked := map[string]bool{}
	for _, k := range r.PostForm["override"] {
		ok := false
		for _, known := range OverrideKinds {
			ok = ok || known == k
		}
		if !ok {
			s.refuse(w, http.StatusBadRequest, "There is no override named "+k+".", "Nothing was changed.", back, "Back")
			return
		}
		ticked[k] = true
	}
	byKind := map[string][]string{}
	for _, f := range s.findings() {
		if !f.Warning {
			byKind[f.Kind] = append(byKind[f.Kind], f.Addr)
		}
	}
	for _, k := range OverrideKinds {
		was := s.flow.Overridden(k)
		if was == ticked[k] {
			continue
		}
		_ = s.flow.SetOverride(k, ticked[k])
		a := byKind[k]
		sort.Strings(a)
		s.opt.Activity.Override(k, strings.Join(a, ","), ticked[k])
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}
