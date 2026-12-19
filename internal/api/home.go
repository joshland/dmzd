// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

// The home pages (R-API-26, Q-WEB-14): each tab of the page edits one section of the document. GET /v1/home reads the sections as JSON; POST /v1/home/plan
// puts the edited sections into the document on disk, keeping every other line and its comments, validates and plans it, and returns the document and the
// plan, which the page applies with POST /v1/apply as any client does.
const (
	HomePath     = "/v1/home"
	HomePlanPath = "/v1/home/plan"
)

// homeFixed are the sections a home page may edit (R-API-26): dmzd's own features, and (Q-WEB-16) the System tab's hostname, a node key, and time
// (R-API-28) with the prompt (R-CFG-65), and the Node tab's WAN and VIPs, node keys an admin may change (R-API-29). A lan entry's dhcp is shared (R-CFG-62).
var homeFixed = []string{"firewall.port_forwards", "firewall.zones", "dns.overrides", "dns.upstream", "ddns", "hostname", "prompt", "time", "wan", "ha.vip", "vpn", "ipsec"}

var homeLanDHCP = regexp.MustCompile(`^lan\[([A-Za-z0-9_-]+)\]\.dhcp$`)

func homeAllowed(id string) bool {
	for _, f := range homeFixed {
		if f == id {
			return true
		}
	}
	return homeLanDHCP.MatchString(id)
}

// homeSteps cuts a section id into its steps: a key, or a lan entry by name.
func homeSteps(id string) []string {
	if m := homeLanDHCP.FindStringSubmatch(id); m != nil {
		return []string{"lan", "[" + m[1] + "]", "dhcp"}
	}
	return strings.Split(id, ".")
}

// HomeNetwork is a LAN of the document, for the page's choices.
type HomeNetwork struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
}

// HomeView is the reply of GET /v1/home.
type HomeView struct {
	Base     string                     `json:"base"`              // the SHA-256 of the document the sections come from
	Managed  string                     `json:"managed,omitempty"` // why the box may not be edited here (R-CLI-57), empty when it may
	Networks []HomeNetwork              `json:"networks"`
	DDNS     []string                   `json:"ddns_providers"` // the providers built (R-DNS-25), for the dynamic DNS tab
	Sections map[string]json.RawMessage `json:"sections"`       // every allowed section, null when the document has none
}

// HomePlanRequest is the body of POST /v1/home/plan.
type HomePlanRequest struct {
	Base     string                     `json:"base"`
	Sections map[string]json.RawMessage `json:"sections"` // null or an empty list removes the key
}

// HomeConflictError says the document changed since the page read it.
type HomeConflictError struct{}

func (*HomeConflictError) Error() string {
	return "the configuration changed since this page read it: reload the page"
}

// HomeRequestError is a request the page should never send.
type HomeRequestError struct{ Msg string }

func (e *HomeRequestError) Error() string { return e.Msg }

func homeBase(doc []byte) string {
	h := sha256.Sum256(doc)
	return hex.EncodeToString(h[:])
}

// Home reads the editable sections of the document on disk (R-API-26).
func (s *Service) Home() (*HomeView, error) {
	doc, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	v, err := config.Parse(doc)
	if err != nil {
		return nil, &InvalidError{[]string{"invalid YAML: " + err.Error()}}
	}
	root, _ := v.(*config.Map)
	if root == nil {
		root = config.NewMap()
	}
	out := &HomeView{Base: homeBase(doc), Networks: []HomeNetwork{}, DDNS: ddns.Providers(), Sections: map[string]json.RawMessage{}}
	if err := managed.Refuse(s.Root, "a change from this page"); err != nil {
		out.Managed = err.Error()
	}
	ids := append([]string(nil), homeFixed...)
	lans, _ := root.Get("lan")
	for _, m := range homeLans(lans) {
		addr, _ := m.Get("address")
		n := homeZoneName(m)
		a, _ := addr.(string)
		if !homeLanDHCP.MatchString("lan[" + n + "].dhcp") {
			continue
		}
		out.Networks = append(out.Networks, HomeNetwork{Name: n, Address: a})
		ids = append(ids, "lan["+n+"].dhcp")
	}
	for _, id := range ids {
		var buf bytes.Buffer
		writeJSON(&buf, valueAt(root, homeSteps(id)))
		out.Sections[id] = buf.Bytes()
	}
	return out, nil
}

// homeLans are the zones of a lan value: the one mapping of the v1 form, or each mapping of the list (R-CFG-12's two forms).
func homeLans(v any) []*config.Map {
	if m, _ := v.(*config.Map); m != nil {
		return []*config.Map{m}
	}
	l, _ := v.([]any)
	var out []*config.Map
	for _, e := range l {
		if m, _ := e.(*config.Map); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// homeZoneName is the name the model gives a lan zone (R-CFG-62): its name, else its link, else lan0. A lan with no name (the v1 mapping, or a
// zone named by its link) is a network of the page all the same.
func homeZoneName(m *config.Map) string {
	for _, k := range []string{"name", "link"} {
		if v, _ := m.Get(k); v != nil {
			if s, _ := v.(string); s != "" {
				return s
			}
		}
	}
	return "lan0"
}

// yamlZoneName is homeZoneName on a YAML node.
func yamlZoneName(e *yaml.Node) string {
	for _, k := range []string{"name", "link"} {
		if v := keyNode(e, k); v != nil && v.Value != "" {
			return v.Value
		}
	}
	return "lan0"
}

func valueAt(v any, steps []string) any {
	for i, st := range steps {
		if name, ok := strings.CutPrefix(st, "["); ok {
			name = strings.TrimSuffix(name, "]")
			if i > 0 && steps[i-1] == "lan" { // a zone, in either form of lan, by the model's name
				var hit any
				for _, m := range homeLans(v) {
					if homeZoneName(m) == name {
						hit = m
						break
					}
				}
				v = hit
				continue
			}
			l, _ := v.([]any)
			v = nil
			for _, e := range l {
				if m, _ := e.(*config.Map); m != nil {
					if n, _ := m.Get("name"); n == name {
						v = m
						break
					}
				}
			}
			continue
		}
		m, _ := v.(*config.Map)
		if m == nil {
			return nil
		}
		v, _ = m.Get(st)
	}
	return v
}

// writeJSON writes a loaded value as JSON, keys in the document's order.
func writeJSON(w *bytes.Buffer, v any) {
	switch x := v.(type) {
	case *config.Map:
		w.WriteByte('{')
		for i, k := range x.Keys() {
			if i > 0 {
				w.WriteByte(',')
			}
			kb, _ := json.Marshal(fmt.Sprint(k))
			w.Write(kb)
			w.WriteByte(':')
			val, _ := x.Get(k)
			writeJSON(w, val)
		}
		w.WriteByte('}')
	case []any:
		w.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				w.WriteByte(',')
			}
			writeJSON(w, e)
		}
		w.WriteByte(']')
	case *big.Int:
		w.WriteString(x.String())
	case config.Timestamp:
		b, _ := json.Marshal(string(x))
		w.Write(b)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			b = []byte("null")
		}
		w.Write(b)
	}
}

// HomePlan puts the sections into the document on disk and plans the result (R-API-26). It returns the document to apply and its plan.
func (s *Service) HomePlan(ctx context.Context, req HomePlanRequest) (string, *apply.ChangePlan, error) {
	if err := managed.Refuse(s.Root, "a change from this page"); err != nil { // R-CLI-57
		return "", nil, &HomeRequestError{err.Error()}
	}
	cur, err := config.ReadFile(s.configPath())
	if err != nil {
		return "", nil, err
	}
	if req.Base != homeBase(cur) {
		return "", nil, &HomeConflictError{}
	}
	if len(req.Sections) == 0 {
		return "", nil, &HomeRequestError{"no section to change"}
	}
	doc, err := HomeSplice(cur, req.Sections)
	if err != nil {
		return "", nil, err
	}
	if errs := s.Validate(doc); len(errs) > 0 {
		return "", nil, &InvalidError{errs}
	}
	if err := s.checkProtected(ScopeOf(ctx), doc); err != nil { // R-SEC-39: said at the review, not only at the apply
		return "", nil, err
	}
	if err := s.checkNodeKeys(ctx, doc); err != nil { // Q-WEB-16: a node key the user may not change is refused at the review too
		return "", nil, err
	}
	cp, err := s.Plan(ctx, doc)
	if err != nil {
		return "", nil, err
	}
	return string(doc), cp, nil
}

// HomeSplice replaces the given sections of a document, keeping every other node, and the comments of the entries that did not change (R-API-26).
func HomeSplice(doc []byte, sections map[string]json.RawMessage) ([]byte, error) {
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, &InvalidError{[]string{"invalid YAML: " + err.Error()}}
	}
	if d.Kind == 0 {
		d = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if d.Kind != yaml.DocumentNode || len(d.Content) != 1 || d.Content[0].Kind != yaml.MappingNode {
		return nil, &InvalidError{[]string{"config must be a YAML mapping"}}
	}
	ids := make([]string, 0, len(sections))
	for id := range sections {
		if !homeAllowed(id) {
			return nil, &HomeRequestError{fmt.Sprintf("%s is not a section this page may change", id)}
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		nv, err := jsonToNode(sections[id])
		if err != nil {
			return nil, &HomeRequestError{fmt.Sprintf("%s: %v", id, err)}
		}
		if err := spliceAt(d.Content[0], homeSteps(id), nv); err != nil {
			return nil, &HomeRequestError{fmt.Sprintf("%s: %v", id, err)}
		}
	}
	return encodeDoc(&d)
}

func encodeDoc(d *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// spliceDoc puts one value at a path of steps (a key, or a list entry "[name]"), keeping every other line and comment: the home sections' splice for a
// path the server chose itself (R-API-31).
func spliceDoc(doc []byte, steps []string, raw json.RawMessage) ([]byte, error) {
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil || d.Kind != yaml.DocumentNode || len(d.Content) != 1 {
		return nil, &InvalidError{[]string{"config must be a YAML mapping"}}
	}
	nv, err := jsonToNode(raw)
	if err != nil {
		return nil, err
	}
	if err := spliceAt(d.Content[0], steps, nv); err != nil {
		return nil, err
	}
	return encodeDoc(&d)
}

func isEmpty(n *yaml.Node) bool {
	return n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null") || (n.Kind == yaml.SequenceNode && len(n.Content) == 0)
}

// spliceAt puts nv at the path under m: an existing value is reconciled with it, a missing key is made, an empty nv removes the key.
func spliceAt(m *yaml.Node, steps []string, nv *yaml.Node) error {
	for i, st := range steps {
		last := i == len(steps)-1
		if name, ok := strings.CutPrefix(st, "["); ok {
			name = strings.TrimSuffix(name, "]")
			zone := i > 0 && steps[i-1] == "lan" // a zone, by the model's name, in either form of lan
			if zone && m.Kind == yaml.MappingNode {
				if yamlZoneName(m) != name {
					return fmt.Errorf("no network named %s", name)
				}
				continue
			}
			if m.Kind != yaml.SequenceNode {
				return errors.New("not a list")
			}
			var hit *yaml.Node
			for _, e := range m.Content {
				if e.Kind == yaml.MappingNode {
					if zone && yamlZoneName(e) == name {
						hit = e
					} else if v := keyNode(e, "name"); !zone && v != nil && v.Value == name {
						hit = e
					}
				}
			}
			if hit == nil {
				return fmt.Errorf("no network named %s", name)
			}
			m = hit
			continue
		}
		if m.Kind != yaml.MappingNode {
			return errors.New("not a mapping")
		}
		idx := -1
		for j := 0; j+1 < len(m.Content); j += 2 {
			if m.Content[j].Value == st {
				idx = j
			}
		}
		if last {
			switch {
			case isEmpty(nv) && idx >= 0:
				m.Content = append(m.Content[:idx], m.Content[idx+2:]...)
			case isEmpty(nv):
			case idx >= 0:
				m.Content[idx+1] = reconcile(m.Content[idx+1], nv)
			default:
				m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: st}, nv)
			}
			return nil
		}
		if idx < 0 {
			if isEmpty(nv) {
				return nil
			}
			child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: st}, child)
			idx = len(m.Content) - 2
		}
		m = m.Content[idx+1]
	}
	return nil
}

func keyNode(m *yaml.Node, key string) *yaml.Node {
	for j := 0; j+1 < len(m.Content); j += 2 {
		if m.Content[j].Value == key {
			return m.Content[j+1]
		}
	}
	return nil
}

// same is whether two nodes hold the same data (comments and layout aside).
func same(a, b *yaml.Node) bool {
	return canon(a) == canon(b)
}

func canon(n *yaml.Node) string {
	var b strings.Builder
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		switch n.Kind {
		case yaml.MappingNode: // the order of keys is not data
			ents := make([]string, 0, len(n.Content)/2)
			for j := 0; j+1 < len(n.Content); j += 2 {
				ents = append(ents, canon(n.Content[j])+":"+canon(n.Content[j+1]))
			}
			sort.Strings(ents)
			b.WriteString("{" + strings.Join(ents, ",") + "}")
		case yaml.SequenceNode:
			b.WriteByte('[')
			for _, e := range n.Content {
				walk(e)
				b.WriteByte(',')
			}
			b.WriteByte(']')
		case yaml.AliasNode:
			walk(n.Alias)
		default: // a quoted scalar is its text; a plain one is what dmzd's reader (YAML 1.1, R-CFG-2) makes of it
			var v any = n.Value
			if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
				if p, err := config.Parse([]byte(n.Value)); err == nil {
					v = p
				}
			}
			fmt.Fprintf(&b, "%T:%v", v, v)
		}
	}
	walk(n)
	return b.String()
}

// reconcile returns the new value, reusing the old nodes (and their comments and style) wherever the data is the same.
func reconcile(old, nv *yaml.Node) *yaml.Node {
	if same(old, nv) {
		return old
	}
	switch {
	case old.Kind == yaml.MappingNode && nv.Kind == yaml.MappingNode:
		out := &yaml.Node{Kind: yaml.MappingNode, Tag: old.Tag, Style: old.Style, HeadComment: old.HeadComment, LineComment: old.LineComment, FootComment: old.FootComment}
		for i := 0; i+1 < len(old.Content); i += 2 { // the keys kept, in the document's order
			if v := keyNode(nv, old.Content[i].Value); v != nil {
				out.Content = append(out.Content, old.Content[i], reconcile(old.Content[i+1], v))
			}
		}
		for j := 0; j+1 < len(nv.Content); j += 2 { // then the new ones
			if keyNode(old, nv.Content[j].Value) == nil {
				out.Content = append(out.Content, nv.Content[j], nv.Content[j+1])
			}
		}
		return out
	case old.Kind == yaml.SequenceNode && nv.Kind == yaml.SequenceNode:
		out := &yaml.Node{Kind: yaml.SequenceNode, Tag: old.Tag, Style: old.Style, HeadComment: old.HeadComment, LineComment: old.LineComment, FootComment: old.FootComment}
		used := make([]bool, len(old.Content))
		picked := make([]*yaml.Node, len(nv.Content))
		for i, e := range nv.Content { // first an unchanged entry, wherever it is now
			for j, o := range old.Content {
				if !used[j] && same(o, e) {
					used[j], picked[i] = true, o
					break
				}
			}
		}
		for i, e := range nv.Content { // then an edited entry in the same place keeps its comment
			if picked[i] != nil {
				continue
			}
			if i < len(old.Content) && !used[i] {
				used[i], picked[i] = true, reconcile(old.Content[i], e)
				continue
			}
			picked[i] = e
		}
		out.Content = picked
		return out
	case old.Kind == yaml.ScalarNode && nv.Kind == yaml.ScalarNode:
		nv.LineComment = old.LineComment
		return nv
	}
	return nv
}

// plainIsNotString is whether dmzd's reader takes the plain text as something else than this string (yes, on, 1.0, null, a date, ...).
func plainIsNotString(s string) bool {
	v, err := config.Parse([]byte(s))
	if err != nil {
		return true
	}
	str, ok := v.(string)
	return !ok || str != s
}

// jsonToNode reads one JSON value into YAML nodes, keys in the order sent. A mapping of scalars inside a list is written in flow style, as the examples are.
func jsonToNode(raw json.RawMessage) (*yaml.Node, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	n, err := readNode(dec, false)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("more than one JSON value")
	}
	return n, nil
}

func readNode(dec *json.Decoder, inList bool) (*yaml.Node, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			flat := true
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				if seen[k] {
					return nil, fmt.Errorf("the key %s twice", k)
				}
				seen[k] = true
				v, err := readNode(dec, false)
				if err != nil {
					return nil, err
				}
				if v.Kind != yaml.ScalarNode {
					flat = false
				}
				m.Content = append(m.Content, strNode(k), v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			if inList && flat {
				m.Style = yaml.FlowStyle
			}
			return m, nil
		case '[':
			l := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			flat := true
			for dec.More() {
				v, err := readNode(dec, true)
				if err != nil {
					return nil, err
				}
				if v.Kind != yaml.ScalarNode {
					flat = false
				}
				l.Content = append(l.Content, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			if flat && len(l.Content) > 0 {
				l.Style = yaml.FlowStyle
			}
			return l, nil
		}
		return nil, fmt.Errorf("unexpected %v", x)
	case string:
		return strNode(x), nil
	case json.Number:
		if _, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: string(x)}, nil
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: string(x)}, nil
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(x)}, nil
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	}
	return nil, fmt.Errorf("unexpected %v", t)
}

// strNode is a string scalar, double-quoted when dmzd's reader would take it plain as something else (R-CFG-2: yes, on, 0755, ...).
func strNode(s string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
	if plainIsNotString(s) || strings.ContainsAny(s, ":#") { // a MAC address is quoted as the examples quote it
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}
