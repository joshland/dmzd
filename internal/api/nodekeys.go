// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"sort"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Q-WEB-16: the page may change a few of the node's own keys (node.yml, R-CFG-58) through the ordinary plan, apply and confirm, each with the scope it
// needs: the hostname and the prompt apply, the WAN admin. Any other node key stays root on the box only (R-CFG-60). The VIPs are no node key since
// R-CFG-66 (Q-CFG-18): they are shared, in dmzd.yml's ha_shared, and a change of them is an ordinary shared change (R-API-30 still takes it to both nodes).
func nodeKeyScope(key string) string {
	switch key {
	case "hostname", "prompt": // the prompt key: R-CFG-65, Q-CFG-16
		return "apply"
	case "wan":
		return "admin"
	}
	return ""
}

// NodeChanges lists the node.yml keys that differ between two documents: each top-level node key, and ha by its own keys (ha.vip). A lan entry's shared
// keys (dhcp, R-CFG-62) are not node keys and are not listed.
func NodeChanges(old, new []byte) ([]string, error) {
	part := func(doc []byte) (*config.Map, error) {
		n, _, err := config.Split(doc)
		if err != nil {
			return nil, err
		}
		v, err := config.Parse(n)
		if err != nil {
			return nil, err
		}
		m, _ := v.(*config.Map)
		if m == nil {
			m = config.NewMap()
		}
		return m, nil
	}
	a, err := part(old)
	if err != nil {
		return nil, err
	}
	b, err := part(new)
	if err != nil {
		return nil, err
	}
	var out []string
	diff := func(x, y *config.Map, prefix string, deeper func(string) bool) {
		seen := map[string]bool{}
		for _, m := range []*config.Map{x, y} {
			for _, k := range m.Keys() {
				ks, _ := k.(string)
				if seen[ks] || ks == "schema_version" {
					continue
				}
				seen[ks] = true
				va, _ := x.Get(ks)
				vb, _ := y.Get(ks)
				if config.Canonical(va) == config.Canonical(vb) {
					continue
				}
				if deeper != nil && deeper(ks) {
					continue
				}
				out = append(out, prefix+ks)
			}
		}
	}
	diff(a, b, "", func(k string) bool {
		if k != "ha" {
			return false
		}
		ha, _ := a.Get("ha")
		hb, _ := b.Get("ha")
		ma, _ := ha.(*config.Map)
		mb, _ := hb.(*config.Map)
		if ma == nil || mb == nil { // ha added or removed as a whole
			return false
		}
		diff(ma, mb, "ha.", nil)
		return true
	})
	sort.Strings(out)
	return out, nil
}

// checkNodeKeys refuses a document that changes a node key the caller may not change from the network (Q-WEB-16, R-CFG-60); root on the box may change
// every one.
func (s *Service) checkNodeKeys(ctx context.Context, doc []byte) error {
	if LocalRoot(ctx) {
		return nil
	}
	cur, err := config.ReadFile(s.configPath())
	if err != nil {
		return err
	}
	keys, err := NodeChanges(cur, doc)
	if err != nil {
		return err
	}
	var bad []string
	for _, k := range keys {
		if need := nodeKeyScope(k); need == "" || !allows(ScopeOf(ctx), need) {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		return &NodeWriteError{Keys: bad}
	}
	return nil
}

// docOnDisk is the document on disk, or nothing when it cannot be read (the caller has just read it).
func docOnDisk(path string) []byte {
	b, _ := config.ReadFile(path)
	return b
}
