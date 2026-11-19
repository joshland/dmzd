// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"strconv"
	"strings"
)

// The diff view of the editor (R-WEB-44): what the admin changed against the file the migrator made, as lines added and removed, so the review of an import
// can be read as a list of the admin's own decisions. It is text computed on the server from two strings; it changes nothing and needs no script.

// lineDiff returns a unified-style listing of a against b: every changed line prefixed "- " (only in a) or "+ " (only in b), with up to ctx unchanged lines
// around each change prefixed "  " and a "@@ line N @@" marker (N the line in b where the hunk starts) before each hunk. It is empty when a == b.
func lineDiff(a, b string, ctx int) string {
	if a == b {
		return ""
	}
	x, y := splitLines(a), splitLines(b)
	lcs := make([][]int, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		kind byte // ' ', '-', '+'
		text string
		bln  int // 1-based line in b at this point
	}
	var ops []op
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], j + 1})
			i++
			j++
		case i < len(x) && (j == len(y) || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', x[i], j + 1})
			i++
		default:
			ops = append(ops, op{'+', y[j], j + 1})
			j++
		}
	}
	keep := make([]bool, len(ops))
	for k, o := range ops {
		if o.kind == ' ' {
			continue
		}
		for m := max(0, k-ctx); m <= min(len(ops)-1, k+ctx); m++ {
			keep[m] = true
		}
	}
	var sb strings.Builder
	for k, o := range ops {
		if !keep[k] {
			continue
		}
		if k == 0 || !keep[k-1] {
			sb.WriteString("@@ line " + strconv.Itoa(o.bln) + " @@\n")
		}
		sb.WriteString(string(o.kind) + " " + o.text + "\n")
	}
	return sb.String()
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Diff and PeerDiff are the changes of this node's file and of the peer's against the converted files (R-WEB-44); empty when nothing was converted here (a
// pasted file has nothing to compare with) or nothing changed.
func (d editData) Diff() string     { return lineDiff(d.YAMLConv, d.YAML, 2) }
func (d editData) PeerDiff() string { return lineDiff(d.PeerConv, d.PeerYAML, 2) }

// HasConv reports whether a converted file is held, so the page says "no changes" instead of saying nothing.
func (d editData) HasConv() bool { return d.YAMLConv != "" }
