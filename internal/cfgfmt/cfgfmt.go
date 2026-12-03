// SPDX-License-Identifier: GPL-2.0-only

// Package cfgfmt rewrites a gateway.yml into the standard shape (Q-CFG-10, R-CFG-56): anchors, aliases and merge keys expanded, one spelling for a boolean,
// two-space indent, comments kept, and a report of every change that is not a reflow. It never changes what the document means: the result has to load to
// the value the source loads to when anchors are allowed, or the rewrite is refused.
package cfgfmt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Result is a formatted document and what was done to it.
type Result struct {
	Out     []byte
	Changes []config.Change // rewrites that change the text beyond layout
	Same    bool            // Out equals the source byte for byte
}

// Format returns src in the standard shape. It refuses a source that does not parse, that has more than one document, or whose rewrite would load to a
// different value.
func Format(src []byte) (*Result, error) {
	ref, err := config.ParseExpanding(src)
	if err != nil {
		return nil, fmt.Errorf("does not load: %w", err)
	}
	if ref == nil { // an empty document stays as it is
		return &Result{Out: src, Same: true}, nil
	}
	var root yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(src)).Decode(&root); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("does not load: %w", err)
	}
	changes, err := config.ExpandNode(&root)
	if err != nil {
		return nil, err
	}
	out, err := config.Encode(&root)
	if err != nil {
		return nil, fmt.Errorf("cannot write the document: %w", err)
	}
	got, err := config.Parse(out)
	if err != nil {
		return nil, fmt.Errorf("the rewritten document does not load (%v); nothing written", err)
	}
	if !reflect.DeepEqual(ref, got) {
		return nil, errors.New("the rewrite would change what the document means; nothing written (report this file)")
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Line < changes[j].Line })
	return &Result{Out: out, Changes: changes, Same: bytes.Equal(out, src)}, nil
}

// Report is the change list as text, one line each, with a count at the end; "" when there is nothing to say.
func Report(cs []config.Change) string {
	if len(cs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.String())
		b.WriteByte('\n')
	}
	return b.String()
}
