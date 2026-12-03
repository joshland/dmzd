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
	allowed     string // the peer's allowed-ips, comma separated (the 4th column after the key)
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
		res = append(res, wgPeer{f[0], key, hs, rx, tx, f[4]})
	}
	return res
}

// DHCPVIPSets are the dynamic sets of table inet dmz that hold the senders of DHCP to a LAN VIP (R-DHCP-15), by kind: the renderer names them
// `<counter>_src` after the counters dhcp_relay_to_vip (udp sport 67, a relay agent) and dhcp_client_to_vip (sport 68, a client).
var DHCPVIPSets = map[string]string{"dhcp_relay_to_vip_src": "relay", "dhcp_client_to_vip_src": "client"}

// DHCPVIPSender is one address in a DHCPVIPSets set.
type DHCPVIPSender struct{ Kind, Sender string }

// ParseDHCPVIPSenders reads `nft -j list ruleset` (or `list set`) and returns the senders in the DHCP-to-VIP sets of table dmz, relays first, each kind in
// the set's order. An element of a set with a timeout is an object {"elem": {"val": ..., "timeout": ..., "expires": ...}}; a plain one is the address.
func ParseDHCPVIPSenders(out string) []DHCPVIPSender {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Table string            `json:"table"`
				Name  string            `json:"name"`
				Elem  []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	var relay, client []DHCPVIPSender
	for _, e := range doc.Nftables {
		st := e.Set
		if st == nil || st.Table != "dmz" || DHCPVIPSets[st.Name] == "" {
			continue
		}
		kind := DHCPVIPSets[st.Name]
		for _, raw := range st.Elem {
			var addr string
			if json.Unmarshal(raw, &addr) != nil {
				var obj struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				}
				if json.Unmarshal(raw, &obj) != nil || obj.Elem.Val == "" {
					continue
				}
				addr = obj.Elem.Val
			}
			if kind == "relay" {
				relay = append(relay, DHCPVIPSender{kind, addr})
			} else {
				client = append(client, DHCPVIPSender{kind, addr})
			}
		}
	}
	return append(relay, client...)
}
