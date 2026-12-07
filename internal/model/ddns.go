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
	// Options are the provider-specific settings (R-DNS-32): server, url, subscription, ...; never a secret.
	Options map[string]string `json:"options,omitempty"`
}

// DDNSOn says whether dmzd keeps the names: at least one, and the switch not off (Q-DNS-13).
func (m *Model) DDNSOn() bool { return len(m.DDNS) > 0 && !m.DDNSOff }

// DDNSDefaultTTL is the record TTL when `ttl` is absent.
const DDNSDefaultTTL = 300

// ddnsItems is the names of `ddns` and whether the switch is off (Q-DNS-13): the list form, or the map form {enabled, names}; enabled defaults to true.
func ddnsItems(cfg dict) ([]any, bool) {
	switch v := get(cfg, "ddns").(type) {
	case []any:
		return v, false
	case dict:
		items, _ := get(v, "names").([]any)
		on, set := get(v, "enabled").(bool)
		return items, set && !on
	}
	return nil, false
}

func resolveDDNS(cfg dict) []DDNS {
	items, _ := ddnsItems(cfg)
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
		if o, ok := get(d, "options").(dict); ok {
			e.Options = map[string]string{}
			for _, k := range o.Keys() {
				if v, ok := o.Get(k); ok {
					e.Options[str(k)] = str(v)
				}
			}
		}
		out = append(out, e)
	}
	return out
}
