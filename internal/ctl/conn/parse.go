// SPDX-License-Identifier: GPL-2.0-only

package conn

import (
	"regexp"
	"strconv"
	"strings"
)

// Entry is one parsed `conntrack -L` / `conntrack -E` line (R-CLI-7). Optional numbers are nil when absent.
type Entry struct {
	Event    string // NEW, UPDATE, DESTROY or ""
	Proto    string
	Protonum int
	TTL      *int
	State    string // "" when the line has none
	Src, Dst string
	Sport    *int
	Dport    *int
	RSrc     string
	RDst     string
	RSport   *int
	RDport   *int
	Flags    []string
	OPackets *int
	OBytes   *int
	RPackets *int
	RBytes   *int
	Age      *int // delta-time
	IcmpType *int
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func num(d map[string]string, k string) *int {
	v, ok := d[k]
	if !ok {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return nil
	}
	return &n
}

var tupleKeys = map[string]bool{"src": true, "dst": true, "sport": true, "dport": true, "type": true, "code": true, "id": true, "packets": true, "bytes": true}

func cutKV(t string) (string, string) {
	k, v, _ := strings.Cut(t, "=")
	return k, v
}

// ParseConntrack parses one line; nil when it is not a conntrack entry (R-CLI-7).
func ParseConntrack(line string) *Entry {
	toks := strings.Fields(line)
	event := ""
	for len(toks) > 0 && strings.HasPrefix(toks[0], "[") {
		t := toks[0]
		toks = toks[1:]
		switch u := strings.ToUpper(strings.Trim(t, "[]")); u {
		case "NEW", "UPDATE", "DESTROY":
			event = u
		}
	}
	if len(toks) > 0 && (toks[0] == "ipv4" || toks[0] == "ipv6") {
		if len(toks) < 2 {
			toks = nil
		} else {
			toks = toks[2:]
		}
	}
	if len(toks) < 3 || !isDigits(toks[1]) {
		return nil
	}
	protonum, err := strconv.Atoi(toks[1])
	if err != nil {
		return nil
	}
	e := &Entry{Event: event, Proto: toks[0], Protonum: protonum}
	rest := toks[2:]
	if len(rest) > 0 && isDigits(rest[0]) {
		if n, err := strconv.Atoi(rest[0]); err == nil {
			e.TTL = &n
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && !strings.Contains(rest[0], "=") && !strings.HasPrefix(rest[0], "[") {
		e.State = rest[0]
		rest = rest[1:]
	}
	orig, reply := map[string]string{}, map[string]string{}
	var cur map[string]string
	extra := map[string]string{}
	for _, t := range rest {
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			e.Flags = append(e.Flags, strings.Trim(t, "[]"))
			continue
		}
		if !strings.Contains(t, "=") {
			continue
		}
		k, v := cutKV(t)
		if k == "src" {
			if cur == nil {
				cur = orig
			} else {
				cur = reply
			}
		}
		if tupleKeys[k] {
			if cur == nil {
				continue
			}
			cur[k] = v
		} else {
			extra[k] = v
		}
	}
	src, ok := orig["src"]
	if !ok {
		return nil
	}
	e.Src, e.Dst = src, orig["dst"]
	e.Sport, e.Dport = num(orig, "sport"), num(orig, "dport")
	e.RSrc, e.RDst = reply["src"], reply["dst"]
	e.RSport, e.RDport = num(reply, "sport"), num(reply, "dport")
	e.OPackets, e.OBytes = num(orig, "packets"), num(orig, "bytes")
	e.RPackets, e.RBytes = num(reply, "packets"), num(reply, "bytes")
	if v := extra["delta-time"]; isDigits(v) {
		if n, err := strconv.Atoi(v); err == nil {
			e.Age = &n
		}
	}
	e.IcmpType = num(orig, "type")
	return e
}

// ParseConntrackOutput parses every line of a `conntrack -L` output.
func ParseConntrackOutput(text string) []*Entry {
	var out []*Entry
	for _, l := range strings.Split(text, "\n") {
		if e := ParseConntrack(l); e != nil {
			out = append(out, e)
		}
	}
	return out
}

// Drop is a parsed `dmz-drop:` kernel log line (R-CLI-8).
type Drop struct {
	TS    string // "YYYY-MM-DD HH:MM:SS" or ""
	KV    map[string]string
	Flags []string
}

var dropFlags = map[string]bool{"SYN": true, "ACK": true, "FIN": true, "RST": true, "PSH": true, "URG": true, "ECE": true, "CWR": true, "DF": true, "MF": true}

var tsRE = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})`)

// Get is the value of a key or "".
func (d *Drop) Get(k string) string { return d.KV[k] }

// Int is the integer value of a key (SPT, DPT, LEN) when it is all digits.
func (d *Drop) Int(k string) (int, bool) {
	v := d.KV[k]
	if !isDigits(v) {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

// ParseDrop parses a kernel log line; nil when it is not a drop (R-CLI-8).
func ParseDrop(line string) *Drop {
	// R-LOG-4
	const prefix = "dmz-drop:"
	i := strings.Index(line, prefix)
	if i < 0 {
		return nil
	}
	d := &Drop{KV: map[string]string{}}
	if m := tsRE.FindStringSubmatch(line); m != nil {
		d.TS = m[1] + " " + m[2]
	}
	for _, t := range strings.Fields(line[i+len(prefix):]) {
		if strings.Contains(t, "=") {
			k, v := cutKV(t)
			d.KV[k] = v
		} else if dropFlags[t] {
			d.Flags = append(d.Flags, t)
		}
	}
	if _, ok := d.KV["SRC"]; !ok {
		return nil
	}
	return d
}

// ParseStats sums the per-CPU lines of `conntrack -S` (R-CLI-14).
func ParseStats(text string) map[string]int {
	tot := map[string]int{}
	for _, line := range strings.Split(text, "\n") {
		for _, t := range strings.Fields(line) {
			if strings.Contains(t, "=") {
				k, v := cutKV(t)
				if k != "cpu" && isDigits(v) {
					n, _ := strconv.Atoi(v)
					tot[k] += n
				}
			}
		}
	}
	return tot
}
