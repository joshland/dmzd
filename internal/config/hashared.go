// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// HASharedKey is the top-level key of dmzd.yml that carries the part of ha that is the same on both nodes of a pair (R-CFG-66, Q-CFG-18): the shared
// addresses (vip, whole), the VRRP id, the secret files and the sync port. The node's own side (enabled, role, interface, peer and the rest) stays in
// node.yml's ha.
const HASharedKey = "ha_shared"

// HASharedKeys are the keys of ha that move to ha_shared.
var HASharedKeys = []string{"vip", "vrid", "auth_pass_file", "sync_key_file", "sync_port"}

func isHAShared(k string) bool {
	for _, s := range HASharedKeys {
		if k == s {
			return true
		}
	}
	return false
}

// cutHAShared returns a copy of the ha value without its shared keys, which it puts into *shared (R-CFG-66), comments kept. An ha that is not a mapping
// is returned as it is.
func cutHAShared(ha *yaml.Node, shared **yaml.Node) *yaml.Node {
	if ha.Kind != yaml.MappingNode {
		return ha
	}
	cp := *ha
	cp.Content = nil
	for i := 0; i+1 < len(ha.Content); i += 2 {
		k, v := ha.Content[i], ha.Content[i+1]
		if !isHAShared(k.Value) {
			cp.Content = append(cp.Content, k, v)
			continue
		}
		if *shared == nil {
			*shared = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		}
		(*shared).Content = append((*shared).Content, k, v)
	}
	return &cp
}

// foldHAShared puts dmzd.yml's ha_shared into the merged mapping's ha (R-CFG-66). An ha_shared without an ha in node.yml, or with another key, is
// refused; a key node.yml's ha also has is replaced by dmzd.yml's, with a warning.
func foldHAShared(out, shared *yaml.Node) ([]string, error) {
	if shared == nil {
		return nil, nil
	}
	if shared.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: %s must be a mapping (vip, vrid, auth_pass_file, sync_key_file, sync_port)", MainFile, HASharedKey)
	}
	ha := keyValue(out, "ha")
	if ha == nil || ha.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: %s is set (the pair's shared addresses), but %s has no ha section: this node's own side comes first, "+
			"`dmzctl links role <LINK> ha --address CIDR --peer IP --as primary|secondary`", MainFile, HASharedKey, NodeFile)
	}
	var warns []string
	for i := 0; i+1 < len(shared.Content); i += 2 {
		k, v := shared.Content[i], shared.Content[i+1]
		if !isHAShared(k.Value) {
			return nil, fmt.Errorf("%s: %s.%s: only vip, vrid, auth_pass_file, sync_key_file and sync_port belong in %s (Q-CFG-18); the node's own side of ha stays in %s",
				MainFile, HASharedKey, k.Value, HASharedKey, NodeFile)
		}
		replaced := false
		for x := 0; x+1 < len(ha.Content); x += 2 {
			if ha.Content[x].Value == k.Value {
				ha.Content[x+1] = v
				replaced = true
				warns = append(warns, fmt.Sprintf("ha.%s is in both %s and %s (%s); %s's is used, remove the copy from %s (the next write moves it, R-CFG-66)",
					k.Value, NodeFile, MainFile, HASharedKey, MainFile, NodeFile))
				break
			}
		}
		if !replaced {
			ha.Content = append(ha.Content, k, v)
		}
	}
	return warns, nil
}
