// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"time"
	_ "time/tzdata" // the zone names are checked against Go's embedded IANA database, so dmzctl validate gives the same answer on any machine (report-130)
)

// tzError says what is wrong with a time.tz value, or "" when it is a valid TZ (R-TIME-17, report-130). A value is one of:
//
//   - a POSIX rule (std offset [dst [offset] [,start[/time],end[/time]]]), parsed by the grammar of POSIX.1 section 8.3;
//   - a zone name of the IANA database (Europe/Berlin), also written :Europe/Berlin;
//   - :/absolute/path to a zone file on the box; the box's files are not visible to the validator, so only the form is checked.
//
// The character check (failoverTZ, no spaces or shell characters, no "..") runs first: the value goes into unit files.
func tzError(v string) string {
	if v == "Local" || v == ":Local" {
		return "'Local' is Go's name for the machine's own zone, not a TZ value"
	}
	if strings.HasPrefix(v, ":/") {
		return ""
	}
	name := strings.TrimPrefix(v, ":")
	if !strings.HasPrefix(v, ":") && posixTZ(v) {
		return ""
	}
	if _, err := time.LoadLocation(name); err == nil && name != "" {
		return ""
	}
	if !strings.HasPrefix(v, ":") && looksPOSIX(v) {
		return "'" + v + "' is not a valid POSIX TZ rule (std offset [dst [offset] [,start[/time],end[/time]]], e.g. CET-1CEST,M3.5.0,M10.5.0/3)"
	}
	return "'" + name + "' is not a time zone name of the IANA database (e.g. Europe/Berlin, America/New_York, UTC)"
}

// looksPOSIX: three letters then a digit or sign, the shape of a rule rather than a zone name (for the error message only).
func looksPOSIX(v string) bool {
	i := 0
	for i < len(v) && isAlpha(v[i]) {
		i++
	}
	return (i >= 3 && i < len(v) && (isDigit(v[i]) || v[i] == '+' || v[i] == '-')) || strings.HasPrefix(v, "<")
}

func isAlpha(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// posixTZ reports whether v is a complete POSIX TZ rule.
func posixTZ(v string) bool {
	p := &tzp{s: v}
	if !p.name() || !p.offset(24) {
		return false
	}
	if p.done() {
		return true
	}
	if !p.name() {
		return false
	}
	if !p.done() && p.peek() != ',' && !p.offset(24) {
		return false
	}
	if p.done() {
		return true
	}
	if !p.eat(',') || !p.rule() || !p.eat(',') || !p.rule() {
		return false
	}
	return p.done()
}

type tzp struct {
	s string
	i int
}

func (p *tzp) done() bool { return p.i == len(p.s) }
func (p *tzp) peek() byte {
	if p.done() {
		return 0
	}
	return p.s[p.i]
}
func (p *tzp) eat(c byte) bool {
	if p.peek() == c {
		p.i++
		return true
	}
	return false
}

// name: three or more letters, or <...> of three or more letters, digits, + and -.
func (p *tzp) name() bool {
	if p.eat('<') {
		j := p.i
		for !p.done() && (isAlpha(p.peek()) || isDigit(p.peek()) || p.peek() == '+' || p.peek() == '-') {
			p.i++
		}
		return p.i-j >= 3 && p.eat('>')
	}
	j := p.i
	for !p.done() && isAlpha(p.peek()) {
		p.i++
	}
	return p.i-j >= 3
}

// num reads 1 to max digits and returns the value.
func (p *tzp) num(max int) (int, bool) {
	n, j := 0, p.i
	for !p.done() && isDigit(p.peek()) && p.i-j < max {
		n = n*10 + int(p.peek()-'0')
		p.i++
	}
	return n, p.i > j
}

// offset: [+-]hh[:mm[:ss]], hours at most maxH, minutes and seconds below 60.
func (p *tzp) offset(maxH int) bool {
	if !p.eat('+') {
		p.eat('-')
	}
	h, ok := p.num(3)
	if !ok || h > maxH {
		return false
	}
	for k := 0; k < 2 && p.eat(':'); k++ {
		if m, ok := p.num(2); !ok || m > 59 {
			return false
		}
	}
	return true
}

// rule: Jn (1-365), n (0-365) or Mm.w.d (m 1-12, w 1-5, d 0-6), then an optional /time (POSIX allows -167 to 167 hours in the extended form).
func (p *tzp) rule() bool {
	switch {
	case p.eat('J'):
		if n, ok := p.num(3); !ok || n < 1 || n > 365 {
			return false
		}
	case p.eat('M'):
		m, ok := p.num(2)
		if !ok || m < 1 || m > 12 || !p.eat('.') {
			return false
		}
		w, ok := p.num(1)
		if !ok || w < 1 || w > 5 || !p.eat('.') {
			return false
		}
		if d, ok := p.num(1); !ok || d > 6 {
			return false
		}
	default:
		if n, ok := p.num(3); !ok || n > 365 {
			return false
		}
	}
	if p.eat('/') {
		return p.offset(167)
	}
	return true
}
