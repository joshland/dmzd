// SPDX-License-Identifier: GPL-2.0-only

// Package dns holds the `dmzctl dns` commands (R-CLI-22): the query log, resolver statistics, cache flush, lease names and live overrides.
package dns

import (
	"regexp"
	"strings"
)

var (
	// R-LOG-7
	queryRE = regexp.MustCompile(`client=(\S+)\s+qname=(\S+)\s+qtype=(\S+)\s+rcode=([A-Z0-9]+)`)
	isoRE   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})`)
)

// Query is one line of the dnsdist query log (R-CLI-9).
type Query struct{ TS, Client, QName, QType, RCode string }

// ParseQuery reads a journal line of namespace dmz-dns: `client=<ip> qname=<name> qtype=<TYPE> rcode=<RCODE>` anywhere in the line (R-CLI-9).
func ParseQuery(line string) (Query, bool) {
	m := queryRE.FindStringSubmatch(line)
	if m == nil {
		return Query{}, false
	}
	q := Query{Client: m[1], QName: m[2], QType: m[3], RCode: m[4]}
	if t := isoRE.FindStringSubmatch(line); t != nil {
		q.TS = t[1] + " " + t[2]
	}
	return q, true
}

// NormName is a name lower-cased, without trailing dot.
func NormName(n string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(n)), ".") }

// NameMatches is true for the name itself and any name below it (R-CLI-9).
func NameMatches(qname, want string) bool {
	q, w := NormName(qname), NormName(want)
	return q == w || strings.HasSuffix(q, "."+w)
}

func (q Query) failed() bool { return strings.ToUpper(q.RCode) != "NOERROR" }
