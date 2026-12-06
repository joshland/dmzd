// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// bgpSession is one dmzbgp_<name> protocol as `birdc show protocols all "dmzbgp_*"` prints it (R-RTG-5).
type bgpSession struct {
	name        string
	established bool
	address     string
	asn         string
	imported    float64
	exported    float64
	preferred   float64
	filtered    float64 // the `filtered` column of the import updates: routes the import filter refused (BIRD keeps none of them)
}

var (
	bgpHeadRe     = regexp.MustCompile(`^(dmzbgp_\S+)\s+BGP\s`)
	bgpRoutesRe   = regexp.MustCompile(`Routes:\s+(\d+) imported,\s+(\d+) exported,\s+(\d+) preferred`)
	bgpImportRe   = regexp.MustCompile(`Import updates:\s+(\d+)\s+(\d+)\s+(\d+)`)
	bgpNeighborRe = regexp.MustCompile(`Neighbor address:\s+(\S+)`)
	bgpNeighASRe  = regexp.MustCompile(`Neighbor AS:\s+(\d+)`)
	bgpStateRe    = regexp.MustCompile(`BGP state:\s+(\w+)`)
)

// parseBirdBGP reads the protocols of `birdc show protocols all`; a protocol that is not a dmzbgp_ BGP one is skipped.
func parseBirdBGP(text string) []bgpSession {
	var out []bgpSession
	var cur *bgpSession
	for _, ln := range strings.Split(text, "\n") {
		if m := bgpHeadRe.FindStringSubmatch(ln); m != nil {
			out = append(out, bgpSession{name: strings.TrimPrefix(m[1], "dmzbgp_")})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if !strings.HasPrefix(ln, " ") && !strings.HasPrefix(ln, "\t") && strings.TrimSpace(ln) != "" && !strings.HasPrefix(ln, "BIRD") {
			cur = nil // the next protocol, not a BGP one of ours
			continue
		}
		if m := bgpStateRe.FindStringSubmatch(ln); m != nil {
			cur.established = m[1] == "Established"
		}
		if m := bgpNeighborRe.FindStringSubmatch(ln); m != nil {
			cur.address = m[1]
		}
		if m := bgpNeighASRe.FindStringSubmatch(ln); m != nil {
			cur.asn = m[1]
		}
		if m := bgpRoutesRe.FindStringSubmatch(ln); m != nil {
			cur.imported, _ = strconv.ParseFloat(m[1], 64)
			cur.exported, _ = strconv.ParseFloat(m[2], 64)
			cur.preferred, _ = strconv.ParseFloat(m[3], 64)
		}
		if m := bgpImportRe.FindStringSubmatch(ln); m != nil {
			cur.filtered, _ = strconv.ParseFloat(m[3], 64)
		}
	}
	return out
}

// bgp exports the sessions of internal BGP (R-RTG-5): up or not, the neighbor's address and AS, the routes imported and exported, the routes the import filter refused. Only
// asked when the configuration has BGP (Source.BGP), so a box without it never runs birdc.
// R-RTG-10: internal BGP is observable
func (s *Source) bgp(ctx context.Context, add func(string, float64, ...string)) {
	r := s.Run.Run(ctx, apply.Cmd{Argv: []string{"birdc", "show", "protocols", "all", `"dmzbgp_*"`}})
	if !r.OK() {
		add("dmz_bgp_birdc_ok", 0)
		return
	}
	add("dmz_bgp_birdc_ok", 1)
	for _, b := range parseBirdBGP(r.Stdout) {
		up := 0.0
		if b.established {
			up = 1
		}
		add("dmz_bgp_session_up", up, "neighbor", b.name)
		add("dmz_bgp_neighbor_info", 1, "neighbor", b.name, "address", b.address, "asn", b.asn)
		add("dmz_bgp_routes_imported", b.imported, "neighbor", b.name)
		add("dmz_bgp_routes_exported", b.exported, "neighbor", b.name)
		add("dmz_bgp_routes_preferred", b.preferred, "neighbor", b.name)
		add("dmz_bgp_import_filtered_total", b.filtered, "neighbor", b.name)
	}
}
