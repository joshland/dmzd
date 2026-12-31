// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The two-file configuration (R-CFG-58 to R-CFG-61, Q-CFG-11): node.yml holds what is true of this node only, dmzd.yml everything else.
const (
	NodeFile = "node.yml"
	MainFile = "dmzd.yml"
	// LegacyFile is the one-file configuration, read for one more release and split by `dmzctl upgrade`.
	LegacyFile = "gateway.yml"
)

// NodeKeys are the top-level keys that belong to node.yml (R-CFG-58). Everything else belongs to dmzd.yml. schema_version is in both.
var NodeKeys = []string{"hostname", "prompt", "links", "wan", "uplinks", "interfaces", "lan", "ha"} // prompt: per node (R-CFG-65, Q-CFG-16); links: Q-CFG-17

// LinksKey is the node key that dmzd.yml carried before Q-CFG-17: a dmzd.yml that still has it is read (with a warning while node.yml has none) and the next
// write moves it to node.yml.
const LinksKey = "links"

func isNodeKey(k string) bool {
	for _, n := range NodeKeys {
		if n == k {
			return true
		}
	}
	return false
}

// SplitLayout is whether the directory of path holds a node.yml and path is the dmzd.yml beside it: the split layout is in force.
func SplitLayout(path string) bool {
	if filepath.Base(path) != MainFile {
		return false
	}
	_, err := os.Stat(filepath.Join(filepath.Dir(path), NodeFile))
	return err == nil
}

func rootOf(doc []byte) (*yaml.Node, *yaml.Node, error) {
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, nil, err
	}
	if d.Kind == 0 { // an empty document
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{m}}, m, nil
	}
	if d.Kind != yaml.DocumentNode || len(d.Content) != 1 || d.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("config must be a YAML mapping")
	}
	return &d, d.Content[0], nil
}

func encode(n *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Split cuts one document into the text of node.yml and of dmzd.yml (R-CFG-58): each top-level key goes to the file that owns it, comments kept, and
// schema_version (when present) heads both.
func Split(doc []byte) (node, shared []byte, err error) {
	_, root, err := rootOf(doc)
	if err != nil {
		return nil, nil, err
	}
	mk := func() (*yaml.Node, *yaml.Node) {
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{m}}, m
	}
	nd, nm := mk()
	sd, sm := mk()
	var zones, timing, hashared *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		switch {
		case k.Value == "schema_version":
			nm.Content = append(nm.Content, k, v)
			sm.Content = append(sm.Content, k, v)
		case k.Value == "lan":
			nm.Content = append(nm.Content, k, cutDhcp(v, &zones))
		case k.Value == "ha":
			nm.Content = append(nm.Content, k, cutHAShared(cutHATiming(v, &timing), &hashared))
		case isNodeKey(k.Value):
			nm.Content = append(nm.Content, k, v)
		default:
			sm.Content = append(sm.Content, k, v)
		}
	}
	if zones != nil { // R-CFG-62: every zone's dhcp, last in dmzd.yml
		sm.Content = append(sm.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ZonesKey}, zones)
	}
	if hashared != nil { // R-CFG-66: the pair's shared part of ha, after zones
		sm.Content = append(sm.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: HASharedKey}, hashared)
	}
	if timing != nil { // R-CFG-63: the pair's HA timing values, after zones
		sm.Content = append(sm.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: HATimingKey}, timing)
	}
	if node, err = encode(nd); err != nil {
		return nil, nil, err
	}
	if shared, err = encode(sd); err != nil {
		return nil, nil, err
	}
	return node, shared, nil
}

func keyValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// Merge joins node.yml and dmzd.yml into one document (R-CFG-59): schema_version once (it must agree), then the node keys, then the shared ones. A key that the
// other file owns, or a key in both, is refused.
func Merge(node, shared []byte) ([]byte, error) {
	b, _, err := MergeWarn(node, shared)
	return b, err
}

// MergeWarn is Merge with the warnings of R-CFG-62: a zone whose dhcp is in both files takes dmzd.yml's, and the warning names the zone and both files.
func MergeWarn(node, shared []byte) ([]byte, []string, error) {
	_, nr, err := rootOf(node)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", NodeFile, err)
	}
	_, sr, err := rootOf(shared)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", MainFile, err)
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	nv, sv := keyValue(nr, "schema_version"), keyValue(sr, "schema_version")
	var warns []string
	if nv != nil && sv != nil && nv.Value != sv.Value {
		// R-CFG-68: two numbers from 2 on are the same features in two layouts (a migration not run yet, or a dmzd.yml copied from a node at
		// the other number): read at the lower one, with a warning; `dmzctl migrate upgrade` brings both to the newest
		a, e1 := strconv.Atoi(nv.Value)
		b, e2 := strconv.Atoi(sv.Value)
		if e1 != nil || e2 != nil || a < 2 || b < 2 {
			return nil, nil, fmt.Errorf("schema_version is %s in %s and %s in %s: both files carry the same one", nv.Value, NodeFile, sv.Value, MainFile)
		}
		if b < a {
			nv = sv
		}
		warns = append(warns, fmt.Sprintf("schema_version is %d in %s and %d in %s: read as schema %d; `dmzctl migrate upgrade` brings both to %d (R-CFG-68)", a, NodeFile, b, MainFile, min(a, b), SchemaLatest))
	}
	switch {
	case nv != nil:
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "schema_version"}, nv)
	case sv != nil:
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "schema_version"}, sv)
	}
	seen := map[string]string{}
	folded := map[string]bool{}
	add := func(r *yaml.Node, file string, wantNode bool) error {
		for i := 0; i+1 < len(r.Content); i += 2 {
			k, v := r.Content[i], r.Content[i+1]
			if !wantNode && (k.Value == ZonesKey || k.Value == HATimingKey || k.Value == HASharedKey) {
				if folded[k.Value] { // folded below from the first one: a second would be lost without a word
					return fmt.Errorf("%s has the key %s twice", file, k.Value)
				}
				folded[k.Value] = true
				continue
			}
			if k.Value == "schema_version" {
				continue
			}
			if !wantNode && k.Value == LinksKey { // Q-CFG-17: written before links became a node key
				if f, dup := seen[k.Value]; dup {
					return fmt.Errorf("the key %s is in both %s and %s: it belongs in %s, remove it from %s", k.Value, f, file, NodeFile, MainFile)
				}
				seen[k.Value] = file
				out.Content = append(out.Content, k, v)
				warns = append(warns, fmt.Sprintf("%s has the key %s: it belongs in %s since 2.5.31 (Q-CFG-17); the next write of the configuration moves it", MainFile, LinksKey, NodeFile))
				continue
			}
			if isNodeKey(k.Value) != wantNode {
				other := MainFile
				if !wantNode {
					other = NodeFile
				}
				return fmt.Errorf("%s has the key %s: it belongs in %s", file, k.Value, other)
			}
			if f, dup := seen[k.Value]; dup {
				if f == file {
					return fmt.Errorf("%s has the key %s twice", file, k.Value)
				}
				return fmt.Errorf("the key %s is in both %s and %s", k.Value, f, file)
			}
			seen[k.Value] = file
			out.Content = append(out.Content, k, v)
		}
		return nil
	}
	if err := add(nr, NodeFile, true); err != nil {
		return nil, nil, err
	}
	if err := add(sr, MainFile, false); err != nil {
		return nil, nil, err
	}
	zw, err := foldZones(out, keyValue(sr, ZonesKey))
	if err != nil {
		return nil, nil, err
	}
	warns = append(warns, zw...)
	tw, err := foldHATiming(out, keyValue(sr, HATimingKey))
	if err != nil {
		return nil, nil, err
	}
	warns = append(warns, tw...)
	hw, err := foldHAShared(out, keyValue(sr, HASharedKey))
	if err != nil {
		return nil, nil, err
	}
	warns = append(warns, hw...)
	b, err := encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{out}})
	return b, warns, err
}

// ReadFile reads the configuration at path (R-CFG-57): with the split layout (path is a dmzd.yml and a node.yml lies beside it) the two files merged into
// one document, otherwise the one file as it is.
func ReadFile(path string) ([]byte, error) {
	b, _, err := ReadFileWarn(path)
	return b, err
}

// ReadFileWarn is ReadFile with the merge's warnings (R-CFG-62), for the callers that show them (doctor, validate).
func ReadFileWarn(path string) ([]byte, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if !SplitLayout(path) {
		return b, nil, nil
	}
	nb, err := os.ReadFile(filepath.Join(filepath.Dir(path), NodeFile))
	if err != nil {
		return nil, nil, err
	}
	stale, err := staleLegacy(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	merged, warns, err := MergeWarn(nb, b)
	if stale != "" {
		warns = append(warns, stale)
	}
	return merged, warns, err
}

// LegacyAfterSplitError is the refusal of Q-CFG-13: a gateway.yml changed after the split. Its message is complete (both files, the way out).
type LegacyAfterSplitError struct {
	Path string
	msg  string
}

func (e *LegacyAfterSplitError) Error() string { return e.msg }

// IsLegacyWarning tells a warning of staleLegacy (a leftover gateway.yml) from the merge's own (R-CFG-62).
func IsLegacyWarning(w string) bool { return strings.Contains(w, LegacyFile+" is not read:") }

// staleLegacy looks for a gateway.yml beside node.yml, which the split layout never reads (Q-CFG-13, option C; report-101). Newer than node.yml it is an
// edit made after the split that someone expects to take effect: an error. Older it is a leftover: a warning. Neither: "".
func staleLegacy(dir string) (string, error) {
	g, err := os.Stat(filepath.Join(dir, LegacyFile))
	if err != nil {
		return "", nil
	}
	n, err := os.Stat(filepath.Join(dir, NodeFile))
	if err != nil {
		return "", nil
	}
	gp, np, mp := filepath.Join(dir, LegacyFile), filepath.Join(dir, NodeFile), filepath.Join(dir, MainFile)
	if g.ModTime().After(n.ModTime()) {
		return "", &LegacyAfterSplitError{Path: gp, msg: fmt.Sprintf("%s was changed after the split, but %s and %s are the configuration now and %s is not read: move the change into %s (the node's "+
			"hostname, wan, lan, ha) or %s (everything else), or let dmzctl migrate split take it (remove %s and %s first); nothing was applied",
			gp, np, mp, LegacyFile, NodeFile, MainFile, np, mp)}
	}
	return fmt.Sprintf("%s: %s is not read: %s and %s are the configuration (it is older than %s, a leftover of the split); remove it", gp, LegacyFile, np, mp, NodeFile), nil
}

// WriteOpts says what WriteFile may change.
type WriteOpts struct {
	NodeWritable bool // node.yml may be rewritten (the takeover, edit node, upgrade, ha convert/add/peer setup); an apply, a sync or a plain edit leaves it
}

// AtomicWrite writes through a temporary file of the same directory and renames it into place: a reader sees the old file or the new one.
func AtomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// WriteFile writes a whole document to the configuration at path (R-CFG-58). With the split layout in force the document is cut: dmzd.yml is always
// written, node.yml only when opts.NodeWritable is set and its part changed; with a node key changed and NodeWritable not set the write is refused and
// nothing is written. Any other path (a legacy gateway.yml) is written as one file.
func WriteFile(path string, data []byte, mode os.FileMode, opts WriteOpts) error {
	if !SplitLayout(path) {
		return AtomicWrite(path, data, mode)
	}
	node, shared, err := Split(data)
	if err != nil {
		return err
	}
	np := filepath.Join(filepath.Dir(path), NodeFile)
	old, err := os.ReadFile(np)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, node) {
		// compare as documents too: a re-encoding that changed only layout is not a change of the node
		oldDoc, e1 := Parse(old)
		newDoc, e2 := Parse(node)
		if e1 != nil || e2 != nil || Canonical(oldDoc) != Canonical(newDoc) {
			// the node part as it was in effect: with dmzd.yml's links when written before Q-CFG-17, so moving them to node.yml is no change of the node
			inEffect := oldDoc
			if e1 == nil {
				inEffect = withLegacyLinks(oldDoc, path)
			}
			moved := e1 == nil && e2 == nil && Canonical(inEffect) == Canonical(newDoc)
			// the shared keys of a lan entry (dhcp, domain, dns, ...) live inside lan, so a change confined to them rewrites node.yml without the node permission
			onlyShared := e1 == nil && e2 == nil && Canonical(withoutSharedZoneKeys(inEffect)) == Canonical(withoutSharedZoneKeys(newDoc))
			if !opts.NodeWritable && !onlyShared && !moved {
				return fmt.Errorf("this write changes %s (the node's own keys), which only the takeover, `dmzctl edit node` and `dmzctl upgrade` write", NodeFile)
			}
			if err := AtomicWrite(np, node, mode); err != nil {
				return err
			}
		}
	}
	return AtomicWrite(path, shared, mode)
}

// withLegacyLinks is the node document doc with the links of the dmzd.yml at path when doc has none and that file has them (written before Q-CFG-17): the
// node part as it was in effect, to tell the move of links from a change of them.
func withLegacyLinks(doc any, path string) any {
	m, ok := doc.(*Map)
	if !ok {
		return doc
	}
	if _, has := m.Get(LinksKey); has {
		return doc
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return doc
	}
	sd, err := Parse(b)
	sm, ok := sd.(*Map)
	if err != nil || !ok {
		return doc
	}
	l, has := sm.Get(LinksKey)
	if !has {
		return doc
	}
	c, _ := Clone(m).(*Map)
	c.Set(LinksKey, l)
	return c
}

// Upgrade splits a legacy one-file configuration into the two files (R-CFG-61). It writes node.yml and dmzd.yml beside gateway.yml, checks that merging them
// gives the original document, and only then returns; the caller removes or renames the legacy file. dir is the directory of gateway.yml.
func Upgrade(dir string) (nodePath, mainPath string, err error) {
	legacy := filepath.Join(dir, LegacyFile)
	b, err := os.ReadFile(legacy)
	if err != nil {
		return "", "", err
	}
	node, shared, err := Split(b)
	if err != nil {
		return "", "", err
	}
	merged, err := Merge(node, shared)
	if err != nil {
		return "", "", err
	}
	want, e1 := Parse(b)
	got, e2 := Parse(merged)
	if e1 != nil || e2 != nil || Canonical(want) != Canonical(got) {
		return "", "", errors.New("the split does not merge back to the original document: nothing was written")
	}
	nodePath, mainPath = filepath.Join(dir, NodeFile), filepath.Join(dir, MainFile)
	if _, err := os.Stat(nodePath); err == nil {
		return "", "", fmt.Errorf("%s already exists", nodePath)
	}
	if err := AtomicWrite(nodePath, node, 0o640); err != nil {
		return "", "", err
	}
	if err := AtomicWrite(mainPath, shared, 0o640); err != nil {
		_ = os.Remove(nodePath)
		return "", "", err
	}
	return nodePath, mainPath, nil
}

// Canonical is a stable text of a loaded document: keys sorted, scalars typed.
func Canonical(v any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case *Map:
			keys := x.Keys()
			names := make([]string, len(keys))
			byName := map[string]any{}
			for i, k := range keys {
				names[i] = fmt.Sprintf("%T:%v", k, k)
				byName[names[i]] = k
			}
			sort.Strings(names)
			b.WriteByte('{')
			for _, n := range names {
				b.WriteString(strconv.Quote(n) + ":")
				val, _ := x.Get(byName[n])
				walk(val)
				b.WriteByte(',')
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for _, e := range x {
				walk(e)
				b.WriteByte(',')
			}
			b.WriteByte(']')
		default:
			fmt.Fprintf(&b, "%T:%v", x, x)
		}
	}
	walk(v)
	return b.String()
}

// WritePair writes a whole document as the two files of the split layout in dir (R-CLI-101: the takeover and `host adopt --write`). It returns the paths of
// node.yml and dmzd.yml; when the second write fails the first is removed again.
func WritePair(dir string, doc []byte, mode os.FileMode) (nodePath, mainPath string, err error) {
	node, shared, err := Split(StampLatest(doc))
	if err != nil {
		return "", "", err
	}
	nodePath, mainPath = filepath.Join(dir, NodeFile), filepath.Join(dir, MainFile)
	oldNode, hadNode := os.ReadFile(nodePath)
	if err := AtomicWrite(nodePath, node, mode); err != nil {
		return "", "", err
	}
	if err := AtomicWrite(mainPath, shared, mode); err != nil {
		if hadNode == nil {
			_ = AtomicWrite(nodePath, oldNode, mode)
		} else {
			_ = os.Remove(nodePath)
		}
		return "", "", err
	}
	return nodePath, mainPath, nil
}

// StampLatest is doc with a schema_version of 2 or later raised to SchemaLatest (R-CFG-68): Split writes the newest layout, so two files it makes
// from a whole document are at the newest schema. Schema 1 and a document without the key stay as they are, and so does a doc that does not load.
func StampLatest(doc []byte) []byte {
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return doc
	}
	m := root.Content[0]
	if m.Kind != yaml.MappingNode {
		return doc
	}
	v := keyValue(m, "schema_version")
	if v == nil || v.Kind != yaml.ScalarNode {
		return doc
	}
	n, err := strconv.ParseInt(v.Value, 10, 64)
	if err != nil || n < 2 || n >= SchemaLatest {
		return doc
	}
	v.Value = strconv.Itoa(SchemaLatest)
	out, err := encode(&root)
	if err != nil {
		return doc
	}
	return out
}

// SharedZoneKeys are the keys of a lan entry that belong to the zone, not to this node's attachment (R-CFG-62, Q-CFG-20 R-CFG-67; "ipv6.ra" is the ra
// key inside ipv6, ZoneIPv6Keys). Split writes them in dmzd.yml's zones.<zone>; node.yml's lan entry keeps the attachment (match, link, name, address,
// network, secondary, the IPv6 address and prefix, lldp). internal/api ZoneKeys, the keys the pair's zone sync compares, is a subset.
var SharedZoneKeys = []string{"dhcp", "domain", "dns", "to_local", "to_wan", "ntp", "remote_networks", "mode"}

// ZoneIPv6Keys are the keys inside a lan entry's ipv6 that belong to the zone (zones.<zone>.ipv6 in dmzd.yml, R-CFG-67).
var ZoneIPv6Keys = []string{"ra"}

func isZoneKey(k string) bool {
	for _, z := range SharedZoneKeys {
		if z == k {
			return true
		}
	}
	return false
}

func isZoneIPv6Key(k string) bool {
	for _, z := range ZoneIPv6Keys {
		if z == k {
			return true
		}
	}
	return false
}

// withoutSharedZoneKeys is doc with the shared keys of each lan entry removed (a copy), to tell a change of the node's own keys from one of the shared ones.
// The HA timing values (R-CFG-63: ha.damping, ha.takeback.delay and .period) and the shared part of ha (R-CFG-66) are shared too and go the same way.
func withoutSharedZoneKeys(doc any) any {
	c := Clone(doc)
	m, ok := c.(*Map)
	if !ok {
		return c
	}
	if ha, ok := m.Get("ha"); ok {
		if hm, ok := ha.(*Map); ok {
			hm.Delete("damping")
			for _, k := range HASharedKeys { // R-CFG-66
				hm.Delete(k)
			}
			if tb, ok := hm.Get("takeback"); ok {
				if tbm, ok := tb.(*Map); ok {
					for _, k := range haTimingTakeback {
						tbm.Delete(k)
					}
					if len(tbm.Keys()) == 0 {
						hm.Delete("takeback")
					}
				}
			}
		}
	}
	lan, ok := m.Get("lan")
	if !ok {
		return c
	}
	strip := func(z any) {
		zm, ok := z.(*Map)
		if !ok {
			return
		}
		for _, k := range SharedZoneKeys {
			zm.Delete(k)
		}
		if v6, ok := zm.Get("ipv6"); ok {
			if v6m, ok := v6.(*Map); ok {
				for _, k := range ZoneIPv6Keys {
					v6m.Delete(k)
				}
				if len(v6m.Keys()) == 0 {
					zm.Delete("ipv6")
				}
			}
		}
	}
	switch l := lan.(type) {
	case *Map:
		strip(l)
	case []any:
		for _, z := range l {
			strip(z)
		}
	}
	return c
}

// ZonesKey is the top-level key of dmzd.yml that defines the zones (R-CFG-62, Q-CFG-12; R-CFG-67, Q-CFG-20): zones.<zone> holds the zone's settings
// (SharedZoneKeys, ipv6.ra); node.yml's lan entry of the same name is this node's attachment to it.
const ZonesKey = "zones"

// zoneKeyOf is the zone name of a lan entry as the model resolves it: its name, else its link, else lan0.
func zoneKeyOf(entry *yaml.Node) string {
	if v := keyValue(entry, "name"); v != nil && v.Value != "" {
		return v.Value
	}
	if v := keyValue(entry, "link"); v != nil && v.Value != "" {
		return v.Value
	}
	return "lan0"
}

// lanEntries are the mapping entries of a lan value: the one mapping of the v1 form, or each mapping of the list.
func lanEntries(lan *yaml.Node) []*yaml.Node {
	switch lan.Kind {
	case yaml.MappingNode:
		return []*yaml.Node{lan}
	case yaml.SequenceNode:
		var out []*yaml.Node
		for _, e := range lan.Content {
			if e.Kind == yaml.MappingNode {
				out = append(out, e)
			}
		}
		return out
	}
	return nil
}

// cutDhcp returns a copy of the lan value without the zone's settings (SharedZoneKeys, ipv6.ra), which it adds to *zones as <zone>: {...} (R-CFG-62,
// R-CFG-67), comments kept. An entry with no zone setting adds nothing.
func cutDhcp(lan *yaml.Node, zones **yaml.Node) *yaml.Node {
	cp := *lan
	cp.Content = append([]*yaml.Node(nil), lan.Content...)
	strip := func(e *yaml.Node) *yaml.Node {
		ce := *e
		ce.Content = nil
		zone := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for i := 0; i+1 < len(e.Content); i += 2 {
			k, v := e.Content[i], e.Content[i+1]
			switch {
			case isZoneKey(k.Value):
				zone.Content = append(zone.Content, k, v)
				continue
			case k.Value == "ipv6" && v.Kind == yaml.MappingNode:
				own := *v
				own.Content = nil
				z6 := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				for j := 0; j+1 < len(v.Content); j += 2 {
					if isZoneIPv6Key(v.Content[j].Value) {
						z6.Content = append(z6.Content, v.Content[j], v.Content[j+1])
					} else {
						own.Content = append(own.Content, v.Content[j], v.Content[j+1])
					}
				}
				if len(z6.Content) > 0 {
					zone.Content = append(zone.Content, k, z6)
				}
				if len(own.Content) > 0 {
					ce.Content = append(ce.Content, k, &own)
				}
				continue
			}
			ce.Content = append(ce.Content, k, v)
		}
		if len(zone.Content) > 0 {
			if *zones == nil {
				*zones = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			(*zones).Content = append((*zones).Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: zoneKeyOf(e)}, zone)
		}
		return &ce
	}
	switch lan.Kind {
	case yaml.MappingNode:
		return strip(lan)
	case yaml.SequenceNode:
		for i, e := range cp.Content {
			if e.Kind == yaml.MappingNode {
				cp.Content[i] = strip(e)
			}
		}
	}
	return &cp
}

// foldZones puts each zone of dmzd.yml's zones into the lan entry of that zone in the merged mapping out (R-CFG-62, R-CFG-67). A key that is not a
// zone setting is refused; a setting that node.yml also has is replaced by dmzd.yml's, with a warning. A zone no lan entry attaches to is refused on an
// HA node (a zone the other node serves alone drops out at failover) and a warning on a single box (Q-CFG-20: the page defines a zone first and binds
// it afterwards); its settings are not used.
func foldZones(out, zones *yaml.Node) ([]string, error) {
	if zones == nil {
		return nil, nil
	}
	if zones.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: %s must be a mapping of zone names", MainFile, ZonesKey)
	}
	var entries []*yaml.Node
	if lan := keyValue(out, "lan"); lan != nil {
		entries = lanEntries(lan)
	}
	haOn := false
	if ha := keyValue(out, "ha"); ha != nil && ha.Kind == yaml.MappingNode {
		if en := keyValue(ha, "enabled"); en != nil && en.Value == "true" {
			haOn = true
		}
	}
	var warns []string
	both := func(name, key string) {
		warns = append(warns, fmt.Sprintf("zone %s: %s is in both %s and %s; %s's is used, remove the copy from %s (the next write moves it, R-CFG-67)", name, key, NodeFile, MainFile, MainFile, NodeFile))
	}
	for i := 0; i+1 < len(zones.Content); i += 2 {
		name, z := zones.Content[i].Value, zones.Content[i+1]
		if z.Kind != yaml.MappingNode && !(z.Kind == yaml.ScalarNode && z.Tag == "!!null") {
			return nil, fmt.Errorf("%s: %s.%s must be a mapping of the zone's settings", MainFile, ZonesKey, name)
		}
		for j := 0; j+1 < len(z.Content); j += 2 {
			k := z.Content[j].Value
			if !isZoneKey(k) && k != "ipv6" {
				return nil, fmt.Errorf("%s: %s.%s.%s: not a zone setting; this node's attachment (link, address, ...) stays in %s's lan (Q-CFG-20)", MainFile, ZonesKey, name, k, NodeFile)
			}
			if k == "ipv6" {
				v := z.Content[j+1]
				if v.Kind != yaml.MappingNode {
					return nil, fmt.Errorf("%s: %s.%s.ipv6 must be a mapping", MainFile, ZonesKey, name)
				}
				for x := 0; x+1 < len(v.Content); x += 2 {
					if !isZoneIPv6Key(v.Content[x].Value) {
						return nil, fmt.Errorf("%s: %s.%s.ipv6.%s: only ra belongs to the zone; the address and prefix stay in %s's lan (Q-CFG-20)", MainFile, ZonesKey, name, v.Content[x].Value, NodeFile)
					}
				}
			}
		}
		var target *yaml.Node
		for _, e := range entries {
			if zoneKeyOf(e) == name {
				target = e
				break
			}
		}
		if target == nil {
			if haOn {
				return nil, fmt.Errorf("%s: zone %s is defined in %s but this node has no lan entry named %s: on an HA pair both nodes serve every zone (Q-CFG-20); attach it (dmzctl links role LINK lan ...) or remove it", MainFile, name, ZonesKey, name)
			}
			warns = append(warns, fmt.Sprintf("zone %s is defined in %s's %s but not attached on this node (no lan entry named %s): its settings are not used (Q-CFG-20)", name, MainFile, ZonesKey, name))
			continue
		}
		for j := 0; j+1 < len(z.Content); j += 2 {
			k, v := z.Content[j], z.Content[j+1]
			var existing *yaml.Node
			at := -1
			for x := 0; x+1 < len(target.Content); x += 2 {
				if target.Content[x].Value == k.Value {
					existing, at = target.Content[x+1], x+1
				}
			}
			if k.Value != "ipv6" {
				if existing != nil {
					target.Content[at] = v
					both(name, k.Value)
				} else {
					target.Content = append(target.Content, k, v)
				}
				continue
			}
			if existing == nil || existing.Kind != yaml.MappingNode {
				if existing != nil {
					target.Content[at] = v
				} else {
					target.Content = append(target.Content, k, v)
				}
				continue
			}
			merged := *existing
			merged.Content = append([]*yaml.Node(nil), existing.Content...)
			for x := 0; x+1 < len(v.Content); x += 2 {
				done := false
				for y := 0; y+1 < len(merged.Content); y += 2 {
					if merged.Content[y].Value == v.Content[x].Value {
						merged.Content[y+1] = v.Content[x+1]
						both(name, "ipv6."+v.Content[x].Value)
						done = true
					}
				}
				if !done {
					merged.Content = append(merged.Content, v.Content[x], v.Content[x+1])
				}
			}
			target.Content[at] = &merged
		}
	}
	return warns, nil
}

// DropKey is the document doc without the top-level key, comments and the order of the other keys kept (Q-CLI-28: `dmzctl links legacy` takes a
// links: left in dmzd.yml out of it). found says whether the key was there.
func DropKey(doc []byte, key string) (out []byte, found bool, err error) {
	root, m, err := rootOf(doc)
	if err != nil {
		return nil, false, err
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			found = true
			break
		}
	}
	if !found {
		return doc, false, nil
	}
	out, err = encode(root)
	return out, true, err
}

// KeepHead is doc with the comment lines that open old put back in front of it (Merge and Split do not carry a file's opening comment, and a re-split
// of the two files, R-CFG-66 R-CFG-67, keeps what the admin wrote at the top). doc is returned as it is when old opens with no comment or doc already
// opens with the same lines.
func KeepHead(old, doc []byte) []byte {
	var head []byte
	rest := old
	for len(rest) > 0 && rest[0] == '#' {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			head = append(head, rest...)
			head = append(head, '\n')
			break
		}
		head = append(head, rest[:i+1]...)
		rest = rest[i+1:]
	}
	if len(head) == 0 || bytes.HasPrefix(doc, head) {
		return doc
	}
	return append(head, doc...)
}
