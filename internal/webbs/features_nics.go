// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// R-WEB-70: on the device the Zones box binds each zone (and the WAN) to one of this machine's NICs, a pick from the list with name, MAC and link. The
// binding is the zone's `match: {mac: ...}`. A zone on a `link` (a VLAN, a bond) is bound through that link and is not offered. On the workstation there is
// no binding: the zones are bound on the device when the document is imported there.

// zoneBind is one zone of the draft as the binding table shows it.
type zoneBind struct {
	Key  string // "wan", "lan" (one mapping) or "lan/<i>" (a list entry): the form field is nic.<Key>
	Name string
	MAC  string // the bound MAC, "" when unbound
	Link string // the zone is on this link instead (not offered)
}

// zoneEntries walks the draft's wan and lan entries, calling fn with each entry's key and mapping node.
func zoneEntries(root *yaml.Node, fn func(key string, n *yaml.Node)) {
	if _, w := mapGet(root, "wan"); w != nil && w.Kind == yaml.MappingNode {
		fn("wan", w)
	}
	_, l := mapGet(root, "lan")
	switch {
	case l == nil:
	case l.Kind == yaml.MappingNode:
		fn("lan", l)
	case l.Kind == yaml.SequenceNode:
		for i, e := range l.Content {
			if e.Kind == yaml.MappingNode {
				fn("lan/"+strconv.Itoa(i), e)
			}
		}
	}
}

func scalarAt(n *yaml.Node, keys ...string) string {
	for _, k := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return ""
		}
		_, n = mapGet(n, k)
	}
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// zoneBindings lists the zones of a draft for the binding table.
func zoneBindings(text string) []zoneBind {
	doc, err := parseTree(text)
	if err != nil {
		return nil
	}
	var out []zoneBind
	zoneEntries(doc.Content[0], func(key string, n *yaml.Node) {
		b := zoneBind{Key: key, Name: scalarAt(n, "name"), MAC: strings.ToLower(scalarAt(n, "match", "mac")), Link: scalarAt(n, "link")}
		if b.Name == "" {
			b.Name = key
		}
		out = append(out, b)
	})
	return out
}

// bindZones sets match: {mac: M} on each zone named in pick (key -> MAC); an empty MAC leaves the zone as it is. A zone on a link is never changed.
func bindZones(text string, pick map[string]string) (string, error) {
	doc, err := parseTree(text)
	if err != nil {
		return "", err
	}
	zoneEntries(doc.Content[0], func(key string, n *yaml.Node) {
		mac := strings.ToLower(strings.TrimSpace(pick[key]))
		if mac == "" || scalarAt(n, "link") != "" {
			return
		}
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "mac"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: mac, Style: yaml.DoubleQuotedStyle}}}
		if i, _ := mapGet(n, "match"); i >= 0 {
			n.Content[i+1] = m
			return
		}
		n.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "match"}, m}, n.Content...)
	})
	return yamlText(doc)
}

// postZoneNICs is POST /feature/zones/nics: bind the zones to the chosen NICs in the session's draft (the device only).
func (s *Server) postZoneNICs(w http.ResponseWriter, r *http.Request) {
	if s.opt.Workstation {
		s.refuse(w, http.StatusConflict, "On the workstation a zone has no NIC.", "Nothing was changed. The zones are bound on the device, when the document is imported there.", "/feature/zones", "Back to Zones")
		return
	}
	if !s.readForm(w, r, "/feature/zones", "Back to Zones") {
		return
	}
	known := map[string]bool{}
	for _, n := range s.nicsNow() {
		known[n.MAC] = true
	}
	pick := map[string]string{}
	for k, v := range r.PostForm {
		if key, ok := strings.CutPrefix(k, "nic."); ok && len(v) > 0 && v[0] != "" {
			if !known[strings.ToLower(v[0])] {
				s.refuse(w, http.StatusBadRequest, "That NIC is not on this machine.", "Nothing was changed. Choose from the list.", "/feature/zones", "Back to Zones")
				return
			}
			pick[key] = v[0]
		}
	}
	next, err := bindZones(s.draftText(), pick)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, "The draft could not be read ("+err.Error()+").", "Nothing was changed.", "/feature/zones", "Back to Zones")
		return
	}
	s.mu.Lock()
	if strings.TrimSpace(s.edit.YAML) != "" {
		s.edit.YAML = next
	} else {
		s.device = next
	}
	s.mu.Unlock()
	s.opt.Activity.Event("feature-nics", "zones", strconv.Itoa(len(pick)))
	http.Redirect(w, r, "/feature/zones?saved=1", http.StatusSeeOther)
}
