// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// BootstrapDocument returns the minimal bootstrap document of a reviewed gateway.yml (R-WEB-61): what makes the node reachable and manageable (links,
// interface names and addresses, host name, the HA block of a pair with its link, the `api` service in lan_to_local of every LAN zone) and none of the
// migrated policy (no DHCP, DNS, rules, port forwards, VPN, routing extras). The result is checked with the core validator; a document that does not
// validate is an error with the validator's messages. It holds no secret value (the HA files are named, not read).
func BootstrapDocument(doc []byte) ([]byte, error) {
	var in map[string]any
	if err := yaml.Unmarshal(doc, &in); err != nil {
		return nil, fmt.Errorf("bootstrap document: %w", err)
	}
	out := map[string]any{}
	for _, k := range []string{"schema_version", "hostname", "links", "ha"} {
		if v, ok := in[k]; ok {
			out[k] = v
		}
	}
	if _, ok := out["schema_version"]; !ok {
		out["schema_version"] = 2
	}
	if w, ok := in["wan"].(map[string]any); ok {
		out["wan"] = keep(w, "match", "name", "link", "mode", "address", "gateway", "dns", "ipv6", "vlan")
	}
	switch l := in["lan"].(type) {
	case map[string]any:
		out["lan"] = bootLan(l)
	case []any:
		var zs []any
		for _, z := range l {
			if m, ok := z.(map[string]any); ok {
				zs = append(zs, bootLan(m))
			}
		}
		out["lan"] = zs
	}
	out["firewall"] = map[string]any{
		"lan_to_wan":   "allow",
		"wan_to_local": []string{"icmp"},
		"lan_to_local": []string{"ssh", "icmp", "api"}, // R-API-8: the node stays manageable
	}
	b, err := yaml.Marshal(out)
	if err != nil {
		return nil, err
	}
	if msgs := Validate(b); len(msgs) > 0 {
		return nil, fmt.Errorf("the bootstrap document does not validate: %s", strings.Join(msgs, "; "))
	}
	return b, nil
}

func keep(m map[string]any, keys ...string) map[string]any {
	o := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			o[k] = v
		}
	}
	return o
}

// bootLan keeps a LAN zone's identity and addresses; DHCP and DNS are written off (an absent block would enable them).
func bootLan(m map[string]any) map[string]any {
	o := keep(m, "match", "name", "link", "mode", "address", "vlan", "ipv6", "zone")
	o["dhcp"] = map[string]any{"enabled": false}
	o["dns"] = map[string]any{"enabled": false}
	return o
}
