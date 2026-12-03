// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rewriting a document into the standard shape (Q-CFG-10, `dmzctl fmt`): the loader refuses anchors, aliases and merge keys (R-CFG-48), so a document that has
// them has to be expanded before it can be loaded at all. ExpandNode does that on the YAML node tree, keeping comments and layout, and says what it did.

// Change is one rewrite made by ExpandNode.
type Change struct {
	Kind   string // "alias", "anchor", "merge", "bool" or "warning"
	Path   string // the key path, as in the validator's messages ("lan[0].dhcp")
	Line   int    // 1-based line of the construct in the source
	Detail string
}

func (c Change) String() string {
	return fmt.Sprintf("line %d  %s  %s: %s", c.Line, c.Kind, c.Path, c.Detail)
}

// ParseExpanding parses a document the way Parse does, but lets anchors, aliases and merge keys through (the budget of R-CFG-47 still applies). It is the
// reference for `dmzctl fmt`: the rewritten document must load, with Parse, to a value equal to this one.
func ParseExpanding(b []byte) (any, error) { return parse(b, true) }

// ExpandNode replaces every alias by a copy of what it names, removes every anchor, and expands every `<<` merge key into the mapping that has it, with the
// precedence of the constructor (an own key wins over a merged one, an earlier merged mapping over a later one). A plain `yes`, `no`, `on` or `off` in a value
// becomes `true` or `false` (same value, one spelling). A key that YAML 1.1 reads as a boolean is reported and not changed. It returns the changes in document
// order. The document budget of R-CFG-47 applies to the expanded size.
func ExpandNode(root *yaml.Node) ([]Change, error) {
	e := &expander{}
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if err := e.walk(root, ""); err != nil {
		return nil, err
	}
	return e.changes, nil
}

type expander struct {
	changes []Change
	nodes   int
}

func (e *expander) add(kind, path string, n *yaml.Node, format string, a ...any) {
	e.changes = append(e.changes, Change{Kind: kind, Path: path, Line: n.Line, Detail: fmt.Sprintf(format, a...)})
}

func (e *expander) spend(n *yaml.Node) error {
	if e.nodes++; e.nodes > MaxNodes {
		return errAt(n, "document too large after expanding aliases and merges (more than %d nodes)", MaxNodes)
	}
	return nil
}

func clone(n *yaml.Node) *yaml.Node {
	c := *n
	c.Anchor = ""
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, x := range n.Content {
		c.Content[i] = clone(x)
	}
	return &c
}

func isMergeKey(k *yaml.Node) bool {
	return k.Kind == yaml.ScalarNode && k.Tag == "!!merge" && k.Style == 0
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func (e *expander) walk(n *yaml.Node, path string) error {
	if err := e.spend(n); err != nil {
		return err
	}
	if n.Kind == yaml.AliasNode {
		target := n.Alias
		e.add("alias", path, n, "*%s expanded (anchor &%s at line %d)", n.Value, n.Value, target.Line)
		c := clone(target)
		c.HeadComment, c.LineComment, c.FootComment = n.HeadComment, n.LineComment, n.FootComment
		*n = *c
		return e.walk(n, path)
	}
	if n.Anchor != "" {
		e.add("anchor", path, n, "&%s removed (its value stays where it is written)", n.Anchor)
		n.Anchor = ""
	}
	switch n.Kind {
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if err := e.walk(c, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		return e.mapping(n, path)
	case yaml.ScalarNode:
		if n.Style == 0 && n.Tag != "!!merge" {
			if b, ok := resolvePlain(n.Value).(bool); ok && n.Value != "true" && n.Value != "false" {
				e.add("bool", path, n, "%s -> %t", n.Value, b)
				n.Value, n.Tag = fmt.Sprint(b), "!!bool"
			}
		}
	}
	return nil
}

type kv struct{ k, v *yaml.Node }

func (e *expander) mapping(n *yaml.Node, path string) error {
	hasMerge := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		if isMergeKey(n.Content[i]) {
			hasMerge = true
		}
	}
	// walk values first (a merge source that is an alias becomes a mapping here), keys are only checked
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if isMergeKey(k) {
			if err := e.walk(v, joinPath(path, "<<")); err != nil {
				return err
			}
			continue
		}
		if k.Kind == yaml.ScalarNode && k.Style == 0 {
			if b, ok := resolvePlain(k.Value).(bool); ok {
				e.add("warning", joinPath(path, k.Value), k, "the key %s is read as the boolean %t (YAML 1.1); quote it if a name was meant", k.Value, b)
			}
		}
		if err := e.walk(v, joinPath(path, k.Value)); err != nil {
			return err
		}
	}
	if !hasMerge {
		return nil
	}
	var merged, own []kv
	var mergeNode *yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if !isMergeKey(k) {
			own = append(own, kv{k, v})
			continue
		}
		mergeNode = k
		switch v.Kind {
		case yaml.MappingNode:
			merged = append(merged, pairsOf(v)...)
		case yaml.SequenceNode:
			for j := len(v.Content) - 1; j >= 0; j-- {
				if v.Content[j].Kind != yaml.MappingNode {
					return errAt(v.Content[j], "expected a mapping for merging")
				}
				merged = append(merged, pairsOf(v.Content[j])...)
			}
		default:
			return errAt(v, "expected a mapping or list of mappings for merging")
		}
	}
	// the constructor sets merged pairs then own pairs into an ordered map: a repeated key keeps its first position and takes the last value
	var out []kv
	pos := map[any]int{}
	for _, p := range append(append([]kv(nil), merged...), own...) {
		id := any(p.k.Value)
		if p.k.Kind == yaml.ScalarNode {
			if p.k.Style == 0 {
				id = ident(resolvePlain(p.k.Value))
			}
		}
		if i, ok := pos[id]; ok {
			out[i].v = p.v
			continue
		}
		pos[id] = len(out)
		out = append(out, p)
	}
	var addedKeys, ownKeys []string
	ownSet := map[any]bool{}
	for _, p := range own {
		ownSet[ident(resolvePlain(p.k.Value))] = true
		ownKeys = append(ownKeys, p.k.Value)
	}
	for _, p := range merged {
		if !ownSet[ident(resolvePlain(p.k.Value))] {
			addedKeys = append(addedKeys, p.k.Value)
		}
	}
	e.add("merge", path, mergeNode, "<< expanded: took %s from the merged mapping(s); kept own %s", listOrNone(addedKeys), listOrNone(ownKeys))
	n.Content = n.Content[:0]
	for _, p := range out {
		n.Content = append(n.Content, p.k, clone(p.v))
	}
	return nil
}

func pairsOf(m *yaml.Node) []kv {
	var out []kv
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, kv{m.Content[i], m.Content[i+1]})
	}
	return out
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "no keys"
	}
	return strings.Join(l, ", ")
}

// Encode writes a node tree as the standard shape: two-space indent, block style as written, comments kept.
func Encode(root *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
