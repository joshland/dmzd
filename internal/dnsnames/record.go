// SPDX-License-Identifier: GPL-2.0-only

// Package dnsnames is the lease-names daemon of dmzd (Q-DNS-5, R-DNSN-1..7): a durable ledger of the names Kea's leases and the shared config give,
// the precedence and collision rules, the canonical table and its hash, the hook intake, and the coalesced dnsdist reload. It is a port of
// ../leaselinkd's dmz-leased (the Zig tests are the oracle).
package dnsnames

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
)

// Source of a record (R-DNSN-1).
const (
	SourceStatic = "static"
	SourceFwA    = "fw-a"
	SourceFwB    = "fw-b"
)

// Record is one ledger entry (R-DNSN-1). Name is the host name as Kea reported it (lower case, as the hook sent it): the zone rules run on it when the
// table is built, so a new leased.json applies without re-reading Kea. A static record's Name is an FQDN with the trailing dot, its Address may be empty.
type Record struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	MAC     string `json:"mac,omitempty"`
	Source  string `json:"source"`
	Seen    int64  `json:"seen"`              // unix seconds: the lease's cltt (grant or renewal), so both nodes agree on it
	Expires int64  `json:"expires,omitempty"` // unix seconds; 0 for static
	Since   int64  `json:"since,omitempty"`   // unix seconds: when this MAC first held this name without a gap; 0 means Seen (R-DNSN-12)
}

// Active is a static record, or a dynamic one whose expiry is after now.
func (r Record) Active(now time.Time) bool {
	return r.Source == SourceStatic || r.Expires > now.Unix()
}

// Loser is a record that lost its name, and to whom.
type Loser struct {
	Rec    Record
	Name   string
	Why    string
	Winner string // the winning address
}

// Result is the table built from a set of records.
type Result struct {
	Names  []leasezones.Name
	Losers []Loser
	Skips  []leasezones.Skip
}

// Resolve builds the table from the records at time now (R-DNSN-2, R-DNSN-3). Same records and same zone table give the same result on every node:
//
//  1. a static record is authoritative: a dynamic record cannot take its name or its address;
//  2. a dynamic record lives until its expiry has passed;
//  3. a name collision between dynamic records is won by the MAC that has held the name longest (R-DNSN-12), and among that MAC's records by the later
//     seen, a tie by the lower MAC (then the lower address);
//  4. the name rules are leasezones' (single label, zone domain, fixed names).
func Resolve(zt *leasezones.Table, recs []Record, now time.Time) Result {
	var res Result
	staticName, staticAddr := map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		if r.Source == SourceStatic {
			staticName[strings.ToLower(r.Name)] = true
			if r.Address != "" {
				staticAddr[r.Address] = true
			}
		}
	}
	type cand struct {
		rec  Record
		fqdn string
		zone string
	}
	by := map[string][]cand{}
	for _, r := range recs {
		if r.Source == SourceStatic || !r.Active(now) || strings.TrimSpace(r.Name) == "" {
			continue
		}
		fqdn, zone, why, ok := zt.Classify(r.Name, r.Address)
		if !ok {
			if why != "" {
				res.Skips = append(res.Skips, leasezones.Skip{IP: r.Address, Host: r.Name, Why: why})
			}
			continue
		}
		if staticName[fqdn] || staticAddr[r.Address] {
			res.Losers = append(res.Losers, Loser{Rec: r, Name: fqdn, Why: "a static record holds the name or the address"})
			continue
		}
		by[fqdn] = append(by[fqdn], cand{r, fqdn, zone})
	}
	for fqdn, cs := range by {
		sort.Slice(cs, func(i, j int) bool { return holds(cs[i].rec, cs[j].rec) })
		w := cs[0]
		res.Names = append(res.Names, leasezones.Name{Name: fqdn, IP: w.rec.Address, MAC: w.rec.MAC, Zone: w.zone})
		for _, l := range cs[1:] {
			res.Losers = append(res.Losers, Loser{Rec: l.rec, Name: fqdn, Why: "superseded by " + w.rec.Address, Winner: w.rec.Address})
		}
	}
	sort.Slice(res.Names, func(i, j int) bool { return res.Names[i].Name < res.Names[j].Name })
	sort.Slice(res.Losers, func(i, j int) bool { return res.Losers[i].Rec.Address < res.Losers[j].Rec.Address })
	return res
}

// since is when the record's MAC began to hold its name (R-DNSN-12).
func (r Record) since() int64 {
	if r.Since > 0 {
		return r.Since
	}
	return r.Seen
}

// holds orders two candidates for one name: the MAC that has held the name longest first (R-DNSN-12: a second MAC cannot take a bound name), then
// better (R-DNSN-2 rule 3) within one MAC and as the tie-break between MACs bound at the same second.
func holds(a, b Record) bool {
	if am, bm := strings.ToLower(a.MAC), strings.ToLower(b.MAC); am != bm && a.since() != b.since() {
		return a.since() < b.since()
	}
	return better(a, b)
}

// better orders two candidates for one name: later seen first, then lower MAC, then lower address (R-DNSN-2 rule 3).
func better(a, b Record) bool {
	if a.Seen != b.Seen {
		return a.Seen > b.Seen
	}
	if am, bm := strings.ToLower(a.MAC), strings.ToLower(b.MAC); am != bm {
		return am < bm
	}
	return a.Address < b.Address
}

// Canonical is the canonical form of a table: one `name TAB address` line per name, sorted (R-DNSN-3).
func Canonical(names []leasezones.Name) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n.Name + "\t" + n.IP + "\n")
	}
	return b.String()
}

// Hash is the table hash both nodes publish (`dmzctl dns status`): SHA-256 of the canonical form, hex.
func Hash(names []leasezones.Name) string {
	h := sha256.Sum256([]byte(Canonical(names)))
	return hex.EncodeToString(h[:])
}
