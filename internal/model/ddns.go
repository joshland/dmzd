// SPDX-License-Identifier: GPL-2.0-only

package model

import "strings"

// DDNS is one entry of the `ddns` list (schema v2; Q-DNS-11, R-DNS-25): the provider keeps Name (an A record) at the WAN's IPv4 address. Zone is the
// provider's zone id, "" to look it up from the name; TTL defaults to 300.
type DDNS struct {
	Provider   string `json:"provider"`
	Name       string `json:"name"`
	Zone       string `json:"zone,omitempty"`
	SecretFile string `json:"secret_file"`
	TTL        int    `json:"ttl"`
}

// DDNSDefaultTTL is the record TTL when `ttl` is absent.
const DDNSDefaultTTL = 300

func resolveDDNS(cfg dict) []DDNS {
	items, _ := get(cfg, "ddns").([]any)
	var out []DDNS
	for _, it := range items {
		d, ok := it.(dict)
		if !ok {
			continue
		}
		e := DDNS{Provider: str(get(d, "provider")), Name: strings.ToLower(strings.TrimSuffix(str(get(d, "name")), ".")),
			SecretFile: str(get(d, "secret_file")), TTL: DDNSDefaultTTL}
		if z, ok := get(d, "zone").(string); ok {
			e.Zone = strings.TrimPrefix(z, "/hostedzone/")
		}
		if t, ok := get(d, "ttl").(int64); ok {
			e.TTL = int(t)
		}
		out = append(out, e)
	}
	return out
}
