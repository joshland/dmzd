// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"bytes"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// Top-level sections as YAML text, for config sync between the HA nodes (docs/dev/design/overlay-api-v2.md S2b): a node sends the text of the sections it shares, the
// peer replaces those sections in its own document and keeps the rest, comments included.

func rootMap(doc *yaml.Node) (*yaml.Node, error) {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the document is not a YAML mapping")
	}
	return doc.Content[0], nil
}

// Sections returns the YAML text of each named top-level key that is present in doc.
func Sections(doc []byte, names []string) (map[string]string, error) {
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	root, err := rootMap(&d)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	out := map[string]string{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i].Value
		if !want[k] {
			continue
		}
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(root.Content[i+1]); err != nil {
			return nil, err
		}
		_ = enc.Close()
		out[k] = buf.String()
	}
	return out, nil
}

// ReplaceSections sets the named top-level keys of doc to the given YAML texts: a name in names with a text is replaced or added, a name in names without one
// is removed. Everything else, comments included, stays.
func ReplaceSections(doc []byte, names []string, sections map[string]string) ([]byte, error) {
	var d yaml.Node
	if err := yaml.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	root, err := rootMap(&d)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		text, have := sections[name]
		idx := -1
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == name {
				idx = i
				break
			}
		}
		if !have {
			if idx >= 0 {
				root.Content = append(root.Content[:idx], root.Content[idx+2:]...)
			}
			continue
		}
		var v yaml.Node
		if err := yaml.Unmarshal([]byte(text), &v); err != nil {
			return nil, fmt.Errorf("section %s: %w", name, err)
		}
		if v.Kind != yaml.DocumentNode || len(v.Content) != 1 {
			return nil, fmt.Errorf("section %s is not one YAML value", name)
		}
		if idx >= 0 {
			root.Content[idx+1] = v.Content[0]
		} else {
			root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, v.Content[0])
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&d); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}
