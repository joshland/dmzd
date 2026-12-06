// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Safe makes text terminal-safe (R-CLI-5): every non-printable character becomes \xNN or \uNNNN.
// R-SEC-12: every dmzctl output of network-derived text goes through Safe
func Safe(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i-1])
		case r == ' ' || (r != ' ' && unicode.IsPrint(r)):
			b.WriteRune(r)
		case r < 256:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// Table renders rows under a header (R-CLI-5): cells made terminal-safe, columns left-justified to the widest cell, two spaces between, no
// trailing spaces, no separators. The header is the first row.
func Table(rows [][]string) string {
	if len(rows) == 0 {
		return ""
	}
	cells := make([][]string, len(rows))
	widths := []int{}
	for i, r := range rows {
		cells[i] = make([]string, len(r))
		for j, c := range r {
			c = Safe(c)
			cells[i][j] = c
			for len(widths) <= j {
				widths = append(widths, 0)
			}
			if w := utf8.RuneCountInString(c); w > widths[j] {
				widths[j] = w
			}
		}
	}
	var b strings.Builder
	for _, r := range cells {
		var line strings.Builder
		for j, c := range r {
			if j > 0 {
				line.WriteString("  ")
			}
			line.WriteString(c)
			line.WriteString(strings.Repeat(" ", widths[j]-utf8.RuneCountInString(c)))
		}
		b.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return b.String()
}

// HumanBytes is base 1024: `<n>B` below 1024, else one decimal and K M G T.
func HumanBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%dB", n)
	}
	f := float64(n)
	for _, u := range []string{"K", "M", "G", "T"} {
		f /= 1024
		if f < 1024 || u == "T" {
			return fmt.Sprintf("%.1f%s", f, u)
		}
	}
	return ""
}

// HumanAge formats integer seconds: `<s>s`, `<m>m<ss>s`, `<h>h<mm>m`, `<d>d<hh>h`.
func HumanAge(s int64) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	case s < 86400:
		return fmt.Sprintf("%dh%02dm", s/3600, s%3600/60)
	}
	return fmt.Sprintf("%dd%02dh", s/86400, s%86400/3600)
}

var durationRE = regexp.MustCompile(`^(\d+)([smhdw])$`)

// ParseSince reads a --since argument into seconds (R-CLI-5).
func ParseSince(v string) (int64, error) {
	m := durationRE.FindStringSubmatch(v)
	if m == nil {
		return 0, Errorf("bad duration '%s' (use e.g. 90s, 15m, 1h, 2d)", v)
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	mult := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m[2]]
	return n * mult, nil
}

// JournalArgs are the journalctl arguments of R-CLI-5 for a duration in seconds.
func JournalSince(seconds int64) string { return fmt.Sprintf("%d seconds ago", seconds) }
