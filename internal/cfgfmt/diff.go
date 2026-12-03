// SPDX-License-Identifier: GPL-2.0-only

package cfgfmt

import (
	"fmt"
	"strings"
)

// Unified is a unified diff of two texts with three lines of context ("" when equal). It is a plain longest-common-subsequence diff for files of a few
// thousand lines; beyond that it says only how many lines differ.
func Unified(a, b []byte, nameA, nameB string) string {
	if string(a) == string(b) {
		return ""
	}
	x, y := splitLines(string(a)), splitLines(string(b))
	if len(x)*len(y) > 25_000_000 {
		return fmt.Sprintf("--- %s\n+++ %s\n(the files are too large to diff: %d and %d lines)\n", nameA, nameB, len(x), len(y))
	}
	// lcs[i][j] is the length of the common subsequence of x[i:] and y[j:]
	lcs := make([][]int32, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int32, len(y)+1)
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
		a, b int // 0-based line numbers in x and y at this op
	}
	var ops []op
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], i, j})
			i++
			j++
		case i < len(x) && (j == len(y) || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', x[i], i, j})
			i++
		default:
			ops = append(ops, op{'+', y[j], i, j})
			j++
		}
	}
	const ctx = 3
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", nameA, nameB)
	for k := 0; k < len(ops); {
		if ops[k].kind == ' ' {
			k++
			continue
		}
		lo := max(k-ctx, 0)
		for lo > 0 && ops[lo-1].kind == ' ' && k-lo < ctx {
			lo--
		}
		hi, quiet := k, 0
		for hi < len(ops) && quiet <= 2*ctx {
			if ops[hi].kind == ' ' {
				quiet++
			} else {
				quiet = 0
			}
			hi++
		}
		hi -= max(quiet-ctx, 0)
		hi = min(hi, len(ops))
		na, nb := 0, 0
		for _, o := range ops[lo:hi] {
			if o.kind != '+' {
				na++
			}
			if o.kind != '-' {
				nb++
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", ops[lo].a+1, na, ops[lo].b+1, nb)
		for _, o := range ops[lo:hi] {
			out.WriteString(string(o.kind) + o.text + "\n")
		}
		k = hi
	}
	return out.String()
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
