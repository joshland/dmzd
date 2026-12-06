// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"fmt"
	"html"
	"html/template"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Structured editors per section (R-WEB-36, the second slice of R-WEB-32). The document the editor holds is parsed into a YAML node tree; every top-level section of
// it gets an editor built from the shape of what is there, not from a fixed list, so every section a converter writes has one:
//
//	scalar                   one input (the node keeps its type while the text still reads as that type)
//	list of scalars          one text box, one item per line
//	list of flat mappings    a table, a remove box per row and one blank row to add
//	mapping                  a fieldset with the editors of its keys
//	anything else            the section as text only
//
// Every section also carries the section as text (the fallback): if that text was changed it replaces the section, otherwise the fields are applied. The whole
// file as text stays too, and wins in the same way. The result is one document, which Check validates and Save writes. Field names are
// "f.<file>.<path>" with the path made of keys and list positions joined by "/", where <file> is "m" (this node's) or "p" (the peer's).

const (
	fileMine = "m"
	filePeer = "p"
)

// yamlText writes a node tree the way the editor shows it.
func yamlText(n *yaml.Node) (string, error) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if err := e.Encode(n); err != nil {
		return "", err
	}
	if err := e.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

func parseTree(text string) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("the document is not a mapping of sections")
	}
	return &doc, nil
}

// sectionsOf lists the top-level keys of a parsed document.
func sectionsOf(doc *yaml.Node) []string {
	m := doc.Content[0]
	var out []string
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, m.Content[i].Value)
	}
	return out
}

func isScalar(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode }

func allScalars(n *yaml.Node) bool {
	for _, c := range n.Content {
		if !isScalar(c) {
			return false
		}
	}
	return true
}

// tableRows tells whether a sequence is a list of mappings whose values are all scalars, and returns its columns in the order they first appear.
func tableCols(n *yaml.Node) ([]string, bool) {
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, false
	}
	var cols []string
	seen := map[string]bool{}
	for _, row := range n.Content {
		if row.Kind != yaml.MappingNode {
			return nil, false
		}
		for i := 0; i+1 < len(row.Content); i += 2 {
			if !isScalar(row.Content[i+1]) {
				return nil, false
			}
			if k := row.Content[i].Value; !seen[k] {
				seen[k] = true
				cols = append(cols, k)
			}
		}
	}
	return cols, true
}

func mapGet(m *yaml.Node, key string) (int, *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i, m.Content[i+1]
		}
	}
	return -1, nil
}

// scalarKind: "bool", "int", "float", "null" or "str", as the node was read.
func scalarKind(n *yaml.Node) string {
	switch n.ShortTag() {
	case "!!bool":
		return "bool"
	case "!!int":
		return "int"
	case "!!float":
		return "float"
	case "!!null":
		return "null"
	}
	return "str"
}

// inferKind is what a text reads as when written plain.
func inferKind(text string) string {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(text), &n); err != nil || n.Kind != yaml.DocumentNode || len(n.Content) != 1 || !isScalar(n.Content[0]) {
		return "str"
	}
	if n.Content[0].Value != text {
		return "str"
	}
	return scalarKind(n.Content[0])
}

func newScalar(text string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Value: text}
	if inferKind(text) == "str" {
		n.Tag = "!!str"
	}
	return n
}

// setScalar gives a node a new text and keeps its type when the text still reads as it, else makes it a string.
func setScalar(n *yaml.Node, text string) {
	if n.Value == text {
		return
	}
	old := scalarKind(n)
	n.Value = text
	n.Style = 0
	n.Tag = ""
	if got := inferKind(text); got == "str" || got != old {
		n.Tag = "!!str"
	}
}

// ---- reading the fields from a post (apply) ----

type applier struct {
	form  url.Values
	file  string
	notes []string // problems in what was posted (a section's text that is not YAML)
}

func (a *applier) name(path string) string { return "f." + a.file + "." + path }

func (a *applier) node(n *yaml.Node, path string) {
	switch {
	case isScalar(n):
		if v, ok := a.form[a.name(path)]; ok && len(v) > 0 {
			setScalar(n, strings.TrimSpace(v[0]))
		}
	case n.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			a.node(n.Content[i+1], path+"/"+n.Content[i].Value)
		}
	case n.Kind == yaml.SequenceNode:
		if cols, ok := tableCols(n); ok {
			a.table(n, cols, path)
		} else if allScalars(n) {
			a.list(n, path)
		} else {
			for i, c := range n.Content {
				a.node(c, path+"/"+strconv.Itoa(i))
			}
		}
	}
}

// list: one item per line; an item whose line is unchanged keeps its node.
func (a *applier) list(n *yaml.Node, path string) {
	v, ok := a.form[a.name(path)]
	if !ok || len(v) == 0 {
		return
	}
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(v[0], "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	old := n.Content
	n.Content = nil
	for i, l := range lines {
		if i < len(old) && old[i].Value == l {
			n.Content = append(n.Content, old[i])
		} else if i < len(old) && len(old) == len(lines) {
			setScalar(old[i], l)
			n.Content = append(n.Content, old[i])
		} else {
			n.Content = append(n.Content, newScalar(l))
		}
	}
	if len(n.Content) > 0 {
		n.Style = 0
	}
}

func (a *applier) table(n *yaml.Node, cols []string, path string) {
	var rows []*yaml.Node
	for i, row := range n.Content {
		p := path + "/" + strconv.Itoa(i)
		if a.form.Get("del."+a.file+"."+p) != "" {
			continue
		}
		for _, col := range cols {
			v, ok := a.form[a.name(p+"/"+col)]
			if !ok || len(v) == 0 {
				continue
			}
			text := strings.TrimSpace(v[0])
			at, cell := mapGet(row, col)
			switch {
			case text == "" && cell != nil: // a blank cell removes the key
				row.Content = append(row.Content[:at], row.Content[at+2:]...)
			case text != "" && cell != nil:
				setScalar(cell, text)
			case text != "":
				row.Content = append(row.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: col, Tag: "!!str"}, newScalar(text))
			}
		}
		rows = append(rows, row)
	}
	fresh := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, col := range cols {
		if t := strings.TrimSpace(a.form.Get(a.name(path + "/new/" + col))); t != "" {
			fresh.Content = append(fresh.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: col, Tag: "!!str"}, newScalar(t))
		}
	}
	if len(fresh.Content) > 0 {
		rows = append(rows, fresh)
	}
	n.Content = rows
}

// applySections returns the text of the document after the posted fields and section texts; if nothing was changed it is the text as it came.
func applySections(text string, form url.Values, file string) (string, []string) {
	doc, err := parseTree(text)
	if err != nil {
		return text, nil
	}
	a := &applier{form: form, file: file}
	root := doc.Content[0]
	before, _ := yamlText(doc)
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		raw, hasRaw := form["raw."+file+"."+key]
		orig := form.Get("rawo." + file + "." + key)
		if hasRaw && len(raw) > 0 && normNL(raw[0]) != normNL(orig) && strings.TrimSpace(raw[0]) != "" {
			sub, err := parseTree(raw[0])
			if err != nil {
				a.notes = append(a.notes, key+": the section text is not valid YAML: "+err.Error())
				continue
			}
			_, v := mapGet(sub.Content[0], key)
			if len(sub.Content[0].Content) != 2 || v == nil {
				a.notes = append(a.notes, key+": the section text must be exactly the one key "+key+":")
				continue
			}
			root.Content[i+1] = v
			continue
		}
		a.node(root.Content[i+1], key)
	}
	after, err := yamlText(doc)
	if err != nil || after == before {
		return text, a.notes
	}
	return after, a.notes
}

func normNL(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r", "")) }

// ---- writing the editors ----

var leadingKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)

// messagesBySection puts each validator message under the section it names (the message starts with the key path: "lan.address ...", "wan: ...").
func messagesBySection(msgs []string, secs []string) map[string][]string {
	known := map[string]bool{}
	for _, s := range secs {
		known[s] = true
	}
	out := map[string][]string{}
	for _, m := range msgs {
		if k := leadingKey.FindString(m); known[k] {
			out[k] = append(out[k], m)
		}
	}
	return out
}

type secWriter struct {
	b    strings.Builder
	file string
	// keep, when set, says which keys below a section are shown ("lan/0/dhcp"); a feature page shows only its own (R-WEB-67)
	keep func(path string) bool
}

func esc(s string) string { return html.EscapeString(s) }

func (w *secWriter) label(path string) string {
	i := strings.LastIndex(path, "/")
	return path[i+1:]
}

func (w *secWriter) node(n *yaml.Node, path string) {
	name := "f." + w.file + "." + path
	switch {
	case isScalar(n):
		fmt.Fprintf(&w.b, `<label class="fld"><span>%s</span><input type="text" name="%s" value="%s" data-kind="%s"></label>`, esc(w.label(path)), esc(name), esc(n.Value), scalarKind(n))
	case n.Kind == yaml.MappingNode:
		if path != "" && strings.Contains(path, "/") {
			fmt.Fprintf(&w.b, `<fieldset class="sub"><legend>%s</legend>`, esc(w.label(path)))
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			child := path + "/" + n.Content[i].Value
			if w.keep != nil && !w.keep(child) {
				continue
			}
			w.node(n.Content[i+1], child)
		}
		if path != "" && strings.Contains(path, "/") {
			w.b.WriteString(`</fieldset>`)
		}
	case n.Kind == yaml.SequenceNode:
		if cols, ok := tableCols(n); ok {
			w.table(n, cols, path)
		} else if allScalars(n) {
			var lines []string
			for _, c := range n.Content {
				lines = append(lines, c.Value)
			}
			fmt.Fprintf(&w.b, `<label class="fld"><span>%s</span><textarea name="%s" rows="%d" spellcheck="false" aria-label="%s, one per line">%s</textarea></label>`,
				esc(w.label(path)), esc(name), max(2, len(lines)+1), esc(w.label(path)), esc(strings.Join(lines, "\n")))
		} else {
			fmt.Fprintf(&w.b, `<fieldset class="sub"><legend>%s</legend>`, esc(w.label(path)))
			for i, c := range n.Content {
				if isScalar(c) {
					fmt.Fprintf(&w.b, `<p class="mut">%s</p>`, esc(c.Value))
					continue
				}
				fmt.Fprintf(&w.b, `<fieldset class="sub"><legend>#%d</legend>`, i+1)
				w.node(c, path+"/"+strconv.Itoa(i))
				w.b.WriteString(`</fieldset>`)
			}
			w.b.WriteString(`</fieldset>`)
		}
	}
}

func (w *secWriter) table(n *yaml.Node, cols []string, path string) {
	fmt.Fprintf(&w.b, `<div class="tbl"><b>%s</b><table><thead><tr>`, esc(w.label(path)))
	for _, c := range cols {
		fmt.Fprintf(&w.b, `<th>%s</th>`, esc(c))
	}
	w.b.WriteString(`<th>remove</th></tr></thead><tbody>`)
	for i, row := range n.Content {
		p := path + "/" + strconv.Itoa(i)
		w.b.WriteString(`<tr>`)
		for _, c := range cols {
			_, cell := mapGet(row, c)
			v, kind := "", "str"
			if cell != nil {
				v, kind = cell.Value, scalarKind(cell)
			}
			fmt.Fprintf(&w.b, `<td><input type="text" name="f.%s.%s/%s" value="%s" data-kind="%s" aria-label="%s %d %s"></td>`, w.file, esc(p), esc(c), esc(v), kind, esc(w.label(path)), i+1, esc(c))
		}
		fmt.Fprintf(&w.b, `<td><input type="checkbox" name="del.%s.%s" value="1" aria-label="remove row %d"></td></tr>`, w.file, esc(p), i+1)
	}
	w.b.WriteString(`<tr class="new">`)
	for _, c := range cols {
		fmt.Fprintf(&w.b, `<td><input type="text" name="f.%s.%s/new/%s" placeholder="new row" aria-label="new %s %s"></td>`, w.file, esc(path), esc(c), esc(w.label(path)), esc(c))
	}
	w.b.WriteString(`<td></td></tr></tbody></table></div>`)
}

// sectionsHTML writes the editors of every top-level section of the document, each with its validator messages and its text. A document that does not parse has
// none: the whole-file text carries the parse error.
func sectionsHTML(text, file string, msgs []string) template.HTML {
	return sectionsHTMLOnly(text, file, msgs, nil)
}

// sectionsHTMLOnly is sectionsHTML for the sections whose key keep accepts (nil: all), for one area of the walk (R-WEB-49).
func sectionsHTMLOnly(text, file string, msgs []string, keep func(string) bool) template.HTML {
	return sectionsHTMLKeys(text, file, msgs, keep, nil)
}

// sectionsHTMLKeys is sectionsHTMLOnly with a filter of the keys below each section (nil: all); the section as text stays whole.
func sectionsHTMLKeys(text, file string, msgs []string, keep func(string) bool, keepPath func(string) bool) template.HTML {
	doc, err := parseTree(text)
	if err != nil {
		return ""
	}
	secs := sectionsOf(doc)
	by := messagesBySection(msgs, secs)
	root := doc.Content[0]
	w := &secWriter{file: file, keep: keepPath}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, val := root.Content[i].Value, root.Content[i+1]
		if keep != nil && !keep(key) {
			continue
		}
		cls := "sec"
		if len(by[key]) > 0 {
			cls += " secbad"
		}
		fmt.Fprintf(&w.b, `<details class="%s" data-sec="%s" open><summary><b>%s</b>`, cls, esc(key), esc(key))
		if n := len(by[key]); n > 0 {
			fmt.Fprintf(&w.b, ` <span class="bad">%d problem(s)</span>`, n)
		}
		w.b.WriteString(`</summary>`)
		if len(by[key]) > 0 {
			w.b.WriteString(`<ul class="bad secmsg">`)
			for _, m := range by[key] {
				fmt.Fprintf(&w.b, `<li>%s</li>`, esc(m))
			}
			w.b.WriteString(`</ul>`)
		}
		w.node(val, key)
		one := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{root.Content[i], val}}
		raw, _ := yamlText(one)
		fmt.Fprintf(&w.b, `<details class="rawsec"><summary>%s as text</summary><textarea name="raw.%s.%s" rows="%d" class="yamlbox" spellcheck="false" aria-label="%s as text">%s</textarea><input type="hidden" name="rawo.%s.%s" value="%s"></details>`,
			esc(key), file, esc(key), min(24, strings.Count(raw, "\n")+1), esc(key), esc(raw), file, esc(key), esc(raw))
		w.b.WriteString(`</details>`)
	}
	return template.HTML(w.b.String()) //nolint:gosec // every value above is escaped
}
