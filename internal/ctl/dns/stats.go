// SPDX-License-Identifier: GPL-2.0-only

package dns

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Flatten turns nested JSON into {"a.b.0": number}, numbers only (R-CLI-22 `dns stats`).
func Flatten(v any, prefix string, out map[string]json.Number) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			Flatten(e, prefix+k+".", out)
		}
	case []any:
		for i, e := range x {
			Flatten(e, prefix+strconv.Itoa(i)+".", out)
		}
	case json.Number:
		out[strings.TrimRight(prefix, ".")] = x
	}
}

// ParseMetrics decodes the JSON of `kresctl metrics` into its numeric leaves.
func ParseMetrics(s string) (map[string]json.Number, error) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data")
	}
	out := map[string]json.Number{}
	Flatten(v, "", out)
	return out, nil
}

func sortedKeys(flat map[string]json.Number) []string {
	keys := make([]string, 0, len(flat))
	for k := range flat {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// pick is the first metric (sorted) whose lower-case name contains every needle.
func pick(flat map[string]json.Number, needles ...string) (json.Number, bool) {
outer:
	for _, k := range sortedKeys(flat) {
		kl := strings.ToLower(k)
		for _, n := range needles {
			if !strings.Contains(kl, n) {
				continue outer
			}
		}
		return flat[k], true
	}
	return "", false
}

// Line is a label and a value of the stats output.
type Line struct{ Label, Value string }

// SummarizeMetrics is the curated list of `dns stats`, matched by substring because the manager's naming is not fixed.
func SummarizeMetrics(flat map[string]json.Number) []Line {
	var lines []Line
	hit, ok1 := pick(flat, "cache", "hit")
	miss, ok2 := pick(flat, "cache", "miss")
	if ok1 && ok2 {
		h, _ := hit.Float64()
		m, _ := miss.Float64()
		if h+m != 0 {
			lines = append(lines, Line{"cache hits", strconv.FormatInt(int64(h), 10)}, Line{"cache misses", strconv.FormatInt(int64(m), 10)},
				Line{"cache hit ratio", fmt.Sprintf("%.1f%%", 100*h/(h+m))})
		}
	}
	for _, p := range []struct {
		label   string
		needles []string
	}{{"requests", []string{"request", "total"}}, {"answers", []string{"answer", "total"}}, {"answers NXDOMAIN", []string{"nxdomain"}},
		{"answers SERVFAIL", []string{"servfail"}}, {"DNSSEC secure", []string{"secure"}}, {"DNSSEC bogus", []string{"bogus"}},
		{"queries to upstream", []string{"query", "upstream"}}} {
		v, ok := pick(flat, p.needles...)
		if !ok {
			continue
		}
		f, _ := v.Float64()
		if f == math.Trunc(f) {
			lines = append(lines, Line{p.label, strconv.FormatInt(int64(f), 10)})
		} else {
			lines = append(lines, Line{p.label, v.String()})
		}
	}
	return lines
}

// DnsdistCounters are the dnsdist counters `dns stats` shows, with their labels.
var DnsdistCounters = [][2]string{{"queries", "queries from clients"}, {"self-answered", "answered by the box itself (overrides, blocks, lease names)"},
	{"responses", "answers from a backend"}, {"frontend-nxdomain", "NXDOMAIN to clients"}, {"frontend-servfail", "SERVFAIL to clients"},
	{"rule-refused", "REFUSED by a rule"}, {"acl-drops", "dropped by the client ACL"}, {"downstream-timeouts", "backend timeouts"}}

var statRE = regexp.MustCompile(`([a-z0-9-]+)\s+(\d+(?:\.\d+)?)`)

// ParseDnsdistStats reads `dumpStats()` output as `<name> <number>` pairs and returns the present counters in DnsdistCounters order.
func ParseDnsdistStats(out string) []Line {
	have := map[string]string{}
	for _, m := range statRE.FindAllStringSubmatch(out, -1) {
		have[m[1]] = m[2]
	}
	var lines []Line
	for _, kv := range DnsdistCounters {
		if v, ok := have[kv[0]]; ok {
			lines = append(lines, Line{kv[1], v})
		}
	}
	return lines
}
