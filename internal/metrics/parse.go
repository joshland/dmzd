// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"encoding/json"
	"strconv"
	"strings"
)

type counter struct {
	table, name    string
	packets, bytes float64
}

// parseCounters reads `nft -j list counters`.
func parseCounters(out string) []counter {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Table   string  `json:"table"`
				Name    string  `json:"name"`
				Packets float64 `json:"packets"`
				Bytes   float64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	var res []counter
	for _, e := range doc.Nftables {
		if c := e.Counter; c != nil {
			res = append(res, counter{c.Table, c.Name, c.Packets, c.Bytes})
		}
	}
	return res
}

// ruleCounter is the counter of one rule of a VPN policy chain (pol_<tunnel>, inb_<tunnel>): the rule's comment names it.
type ruleCounter struct {
	table, chain, rule string
	packets, bytes     float64
}

// parseRuleCounters reads `nft -j list ruleset` and returns the counter of every rule in a chain named pol_* or inb_* that has one.
func parseRuleCounters(out string) []ruleCounter {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Table   string                       `json:"table"`
				Chain   string                       `json:"chain"`
				Comment string                       `json:"comment"`
				Expr    []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	var res []ruleCounter
	for _, e := range doc.Nftables {
		r := e.Rule
		if r == nil || !(strings.HasPrefix(r.Chain, "pol_") || strings.HasPrefix(r.Chain, "inb_")) {
			continue
		}
		for _, x := range r.Expr {
			raw, ok := x["counter"]
			if !ok {
				continue
			}
			var c struct {
				Packets float64 `json:"packets"`
				Bytes   float64 `json:"bytes"`
			}
			if json.Unmarshal(raw, &c) != nil {
				break
			}
			res = append(res, ruleCounter{r.Table, r.Chain, r.Comment, c.Packets, c.Bytes})
			break
		}
	}
	return res
}

type wgPeer struct {
	iface, peer string
	handshake   float64
	rx, tx      float64
}

// parseWgDump reads `wg show all dump`: an interface line has 5 fields, a peer line 9. The peer is named by the first 8 characters of its public key.
func parseWgDump(out string) []wgPeer {
	var res []wgPeer
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(ln, "\t")
		if len(f) < 9 {
			continue
		}
		hs, _ := strconv.ParseFloat(f[5], 64)
		rx, _ := strconv.ParseFloat(f[6], 64)
		tx, _ := strconv.ParseFloat(f[7], 64)
		key := f[1]
		if len(key) > 8 {
			key = key[:8]
		}
		res = append(res, wgPeer{f[0], key, hs, rx, tx})
	}
	return res
}
