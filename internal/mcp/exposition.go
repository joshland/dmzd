// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"strconv"
	"strings"
)

// promSample is one line of the Prometheus text format: the name, the label text as written ({a="b",...} or ""), the value.
type promSample struct {
	Name   string
	Labels string
	Value  float64
}

// exposition is a parsed scrape: the samples in order and each family's TYPE and HELP.
type exposition struct {
	Samples []promSample
	Type    map[string]string
	Help    map[string]string
}

// parseExposition reads the Prometheus text format (version 0.0.4). A line it cannot read is skipped.
func parseExposition(text string) *exposition {
	e := &exposition{Type: map[string]string{}, Help: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			f := strings.SplitN(line, " ", 4)
			if len(f) >= 4 && f[1] == "HELP" {
				e.Help[f[2]] = f[3]
			}
			if len(f) >= 4 && f[1] == "TYPE" {
				e.Type[f[2]] = f[3]
			}
			continue
		}
		name, labels, rest := line, "", ""
		if i := strings.IndexByte(line, '{'); i >= 0 {
			j := closingBrace(line, i)
			if j < 0 {
				continue
			}
			name, labels, rest = line[:i], line[i:j+1], strings.TrimSpace(line[j+1:])
		} else if i := strings.IndexAny(line, " \t"); i >= 0 {
			name, rest = line[:i], strings.TrimSpace(line[i:])
		} else {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		e.Samples = append(e.Samples, promSample{Name: name, Labels: labels, Value: v})
	}
	return e
}

// closingBrace is the index of the } that closes the label set opened at i, skipping quoted values (with \" escapes).
func closingBrace(s string, i int) int {
	inQ := false
	for k := i + 1; k < len(s); k++ {
		switch {
		case inQ && s[k] == '\\':
			k++
		case s[k] == '"':
			inQ = !inQ
		case !inQ && s[k] == '}':
			return k
		}
	}
	return -1
}

// family is the metric family a sample name belongs to: summaries and histograms write _sum, _count and _bucket under the family's TYPE.
func (e *exposition) family(name string) string {
	if _, ok := e.Type[name]; ok {
		return name
	}
	for _, suf := range []string{"_bucket", "_sum", "_count", "_total", "_created"} {
		if b := strings.TrimSuffix(name, suf); b != name {
			if _, ok := e.Type[b]; ok {
				return b
			}
		}
	}
	return name
}

// isCounter says whether a sample only grows: its family is a counter, or (untyped) its name ends in _total.
func (e *exposition) isCounter(name string) bool {
	switch e.Type[e.family(name)] {
	case "counter":
		return true
	case "gauge":
		return false
	case "histogram", "summary":
		return strings.HasSuffix(name, "_count") || strings.HasSuffix(name, "_sum") || strings.HasSuffix(name, "_bucket")
	}
	return strings.HasSuffix(name, "_total")
}
