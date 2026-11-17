// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// Node is one element of the OPNsense config.xml: the export is a plain tree, so it is read as one instead of being bound to a struct per release.
type Node struct {
	Name string
	Text string
	Attr map[string]string
	Kids []*Node
}

func parseTree(r io.Reader) (*Node, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	var stack []*Node
	var root *Node
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &Node{Name: t.Name.Local}
			for _, a := range t.Attr {
				if n.Attr == nil {
					n.Attr = map[string]string{}
				}
				n.Attr[a.Name.Local] = a.Value
			}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.Kids = append(p.Kids, n)
			} else if root == nil {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				n := stack[len(stack)-1]
				n.Text = strings.TrimSpace(n.Text)
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		}
	}
	if root == nil {
		return nil, errors.New("no XML element found")
	}
	return root, nil
}

// Child is the first child with that name, or nil.
func (n *Node) Child(name string) *Node {
	if n == nil {
		return nil
	}
	for _, k := range n.Kids {
		if k.Name == name {
			return k
		}
	}
	return nil
}

// Children are all children with that name.
func (n *Node) Children(name string) []*Node {
	var out []*Node
	if n == nil {
		return nil
	}
	for _, k := range n.Kids {
		if k.Name == name {
			out = append(out, k)
		}
	}
	return out
}

// At follows a slash-separated path of first children.
func (n *Node) At(path string) *Node {
	for _, p := range strings.Split(path, "/") {
		if n == nil {
			return nil
		}
		n = n.Child(p)
	}
	return n
}

// Str is the text of the node at path, "" when absent.
func (n *Node) Str(path string) string {
	if c := n.At(path); c != nil {
		return c.Text
	}
	return ""
}

// On is whether the node at path holds 1/yes/on/true.
func (n *Node) On(path string) bool {
	switch strings.ToLower(n.Str(path)) {
	case "1", "yes", "on", "true", "enabled":
		return true
	}
	return false
}

// Flag is true when the element at path is present and not "0": pfSense writes a switch as an empty element (`<enable></enable>`, `<disabled></disabled>`),
// OPNsense as 1 (R-MIG-11).
func (n *Node) Flag(path string) bool {
	c := n.At(path)
	if c == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(c.Text)) {
	case "0", "no", "false", "off":
		return false
	}
	return true
}

// Count is the number of descendants, for the report's "not migrated" sizes.
func (n *Node) Count() int {
	c := 0
	for _, k := range n.Kids {
		c += 1 + k.Count()
	}
	return c
}
