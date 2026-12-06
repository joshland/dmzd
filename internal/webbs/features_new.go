// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"net/http"
	"strings"

	"gopkg.in/yaml.v3"
)

// R-WEB-72: Time, IPv6 tunnels and DynDNS get their editors. A section that is absent has no editor (R-WEB-36 draws what is there), so a box that is off
// offers "Turn on", which adds a starting section to the draft. Time starts from a usable default; the tunnel and DynDNS start with their required values
// empty, so the box is red and the validator names what to fill in, never a placeholder that would pass.

// starter is the section a feature's "Turn on" adds: where (a path of mapping keys) and what (YAML).
type starter struct {
	path []string
	yaml string
	note string
}

var starters = map[string]starter{
	"time": {[]string{"time"}, "servers:\n  - {host: pool.ntp.org, pool: true}\n", "pool.ntp.org as a pool; change or add servers"},
	"tunnels6": {[]string{"wan", "ipv6"}, "mode: tunnel\ntunnel:\n  type: he\n  server_ipv4: \"\"\n  client_ipv6: \"\"\n  server_ipv6: \"\"\n",
		"fill in the values from the tunnel broker's page"},
	"ddns": {[]string{"ddns"}, "- provider: cloudflare\n  name: \"\"\n  zone: \"\"\n  secret_file: /etc/dmz/ddns/cloudflare.secret\n",
		"fill in the name and zone; the token goes in the secret file"},
}

// addStarter adds a feature's starting section to the document text. It refuses when the place is taken (wan.ipv6 with another mode is the Zones box's).
func addStarter(text, id string) (string, error) {
	st, ok := starters[id]
	if !ok {
		return "", fmt.Errorf("this feature has no starting section")
	}
	doc, err := parseTree(text)
	if err != nil {
		return "", err
	}
	var val yaml.Node
	if err := yaml.Unmarshal([]byte(st.yaml), &val); err != nil {
		return "", err
	}
	m := doc.Content[0]
	for i, k := range st.path {
		_, n := mapGet(m, k)
		last := i == len(st.path)-1
		switch {
		case n != nil && last:
			return "", fmt.Errorf("%s is already set: edit it below", strings.Join(st.path, "."))
		case n != nil && n.Kind != yaml.MappingNode:
			return "", fmt.Errorf("%s is not a mapping", strings.Join(st.path[:i+1], "."))
		case n == nil && last:
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, val.Content[0])
		case n == nil:
			n = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, n)
		}
		m = n
	}
	return yamlText(doc)
}

// postFeatureOn is POST /feature/{id}/on: add the starting section to the session's draft (never a file).
func (s *Server) postFeatureOn(w http.ResponseWriter, r *http.Request) {
	f, ok := featureByID(r.PathValue("id"))
	if !ok {
		s.refuse(w, http.StatusNotFound, "There is no such feature.", "Nothing was changed.", "/", "Back to the start")
		return
	}
	if !s.readForm(w, r, "/feature/"+f.ID, "Back to "+f.Title) {
		return
	}
	text := s.draftText()
	next, err := addStarter(text, f.ID)
	if err != nil {
		p := s.featurePage(f)
		p.Notes = []string{err.Error()}
		s.render(w, "feature", p)
		return
	}
	s.mu.Lock()
	if strings.TrimSpace(s.edit.YAML) != "" {
		s.edit.YAML = next
	} else {
		s.device = next
	}
	s.mu.Unlock()
	s.opt.Activity.Event("feature-on", "feature", f.ID)
	http.Redirect(w, r, "/feature/"+f.ID, http.StatusSeeOther)
}
