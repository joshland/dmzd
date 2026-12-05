// SPDX-License-Identifier: GPL-2.0-only

// Package config loads gateway.yml (schema v1) with YAML 1.1 scalar semantics, as the formula's PyYAML safe_load does.
// It implements spec file 01 (R-CFG-1 to 3). Validation is package validate (02).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// DefaultPath is the configuration path when neither DMZ_CONFIG nor DMZ_ROOT is set.
const DefaultPath = "/etc/dmz/gateway.yml"

// Path is the configuration file path (R-CFG-1): DMZ_CONFIG replaces the whole path, otherwise DMZ_ROOT is prefixed to DefaultPath. With the split layout
// in force (a node.yml beside it, R-CFG-58) the path is the dmzd.yml of the same directory.
func Path(getenv func(string) string) string {
	if p := getenv("DMZ_CONFIG"); p != "" {
		return p
	}
	root := getenv("DMZ_ROOT")
	dir := filepath.Dir(root + DefaultPath)
	if _, err := os.Stat(filepath.Join(dir, NodeFile)); err == nil {
		return filepath.Join(dir, MainFile)
	}
	return root + DefaultPath
}

// Load reads and parses the file at path (the two files merged when the split layout is in force, R-CFG-59).
func Load(path string) (any, error) {
	b, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses one YAML document into the value tree described in value.go. An empty document is nil. Whether the
// result is a mapping is the validator's first check (R-CFG-1: `config must be a YAML mapping`), not an error here.
func Parse(b []byte) (any, error) { return parse(b, false) }

// parse is Parse; allowAliases lifts the R-CFG-48 refusal, for the tests of the constructor and its budget (R-CFG-47) only.
func parse(b []byte, allowAliases bool) (any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("expected a single document in the stream")
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("not a YAML document")
	}
	if !allowAliases {
		if err := refuseAnchors(doc.Content[0]); err != nil {
			return nil, err
		}
	}
	c := &ctor{}
	return c.construct(doc.Content[0])
}

func errAt(n *yaml.Node, format string, a ...any) error {
	return fmt.Errorf("line %d, column %d: %s", n.Line, n.Column, fmt.Sprintf(format, a...))
}

// refuseAnchors walks the document once, in order, without following aliases, and refuses the first anchor, alias or `<<` merge key (R-CFG-48, Q-CFG-7).
func refuseAnchors(n *yaml.Node) error {
	const what = "YAML anchors, aliases and merge keys are not allowed; write the value where it applies"
	switch {
	case n.Kind == yaml.AliasNode:
		return errAt(n, "%s (alias *%s)", what, n.Value)
	case n.Anchor != "":
		return errAt(n, "%s (anchor &%s)", what, n.Anchor)
	case n.Kind == yaml.ScalarNode && n.Tag == "!!merge" && n.Style == 0 && n.Value == "<<":
		return errAt(n, "%s (merge key <<)", what)
	}
	for _, c := range n.Content {
		if err := refuseAnchors(c); err != nil {
			return err
		}
	}
	return nil
}

// MaxNodes is the budget of one document (R-CFG-47): the number of nodes the constructor visits, counting every visit of an aliased or merged node. A real
// gateway.yml has a few thousand; the cap stops an alias bomb ("billion laughs") long before it costs memory.
const MaxNodes = 100_000

// ctor builds the value tree and counts what it visits.
type ctor struct{ nodes int }

func (c *ctor) spend(n *yaml.Node) error {
	if c.nodes++; c.nodes > MaxNodes {
		return errAt(n, "document too large after expanding aliases and merges (more than %d nodes)", MaxNodes)
	}
	return nil
}

func (c *ctor) construct(n *yaml.Node) (any, error) {
	if err := c.spend(n); err != nil {
		return nil, err
	}
	switch n.Kind {
	case yaml.AliasNode:
		return c.construct(n.Alias)
	case yaml.ScalarNode:
		return constructScalar(n)
	case yaml.SequenceNode:
		if n.Style&yaml.TaggedStyle != 0 && n.Tag != "!!seq" {
			return nil, errAt(n, "unsupported tag %s", n.Tag)
		}
		out := make([]any, 0, len(n.Content))
		for _, e := range n.Content {
			v, err := c.construct(e)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		if n.Style&yaml.TaggedStyle != 0 && n.Tag != "!!map" {
			return nil, errAt(n, "unsupported tag %s", n.Tag)
		}
		return c.constructMap(n)
	}
	return nil, errAt(n, "unexpected node")
}

func constructScalar(n *yaml.Node) (any, error) {
	if n.Style&yaml.TaggedStyle != 0 {
		v, err := taggedScalar(n.Tag, n.Value)
		if err != nil {
			return nil, errAt(n, "%v", err)
		}
		return v, nil
	}
	if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return n.Value, nil
	}
	return resolvePlain(n.Value), nil
}

type pair struct{ k, v *yaml.Node }

// mappingPairs lists the key/value nodes of a mapping in the order PyYAML builds the dict from: for `<<`, the merged
// mappings first (of a sequence of mappings, the last one first, so that an earlier mapping wins), then the mapping's own pairs.
func (c *ctor) mappingPairs(n *yaml.Node) ([]pair, error) {
	if err := c.spend(n); err != nil {
		return nil, err
	}
	if n.Kind == yaml.AliasNode {
		return c.mappingPairs(n.Alias)
	}
	if n.Kind != yaml.MappingNode {
		return nil, errAt(n, "expected a mapping for merging, but found %s", kindName(n))
	}
	var merged, own []pair
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.Tag == "!!merge" && k.Style == 0 {
			switch src := resolveAlias(v); src.Kind {
			case yaml.MappingNode:
				p, err := c.mappingPairs(src)
				if err != nil {
					return nil, err
				}
				merged = append(merged, p...)
			case yaml.SequenceNode:
				for j := len(src.Content) - 1; j >= 0; j-- {
					p, err := c.mappingPairs(src.Content[j])
					if err != nil {
						return nil, err
					}
					merged = append(merged, p...)
				}
			default:
				return nil, errAt(v, "expected a mapping or list of mappings for merging, but found %s", kindName(src))
			}
			continue
		}
		own = append(own, pair{k, v})
	}
	return append(merged, own...), nil
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func kindName(n *yaml.Node) string {
	switch n.Kind {
	case yaml.ScalarNode:
		return "scalar"
	case yaml.SequenceNode:
		return "sequence"
	case yaml.MappingNode:
		return "mapping"
	}
	return "node"
}

func (c *ctor) constructMap(n *yaml.Node) (*Map, error) {
	pairs, err := c.mappingPairs(n)
	if err != nil {
		return nil, err
	}
	m := NewMap()
	for _, p := range pairs {
		k, err := c.construct(p.k)
		if err != nil {
			return nil, err
		}
		switch k.(type) {
		case []any, *Map:
			return nil, errAt(p.k, "found unhashable key")
		}
		v, err := c.construct(p.v)
		if err != nil {
			return nil, err
		}
		m.Set(k, v)
	}
	return m, nil
}
