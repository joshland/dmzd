// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The `sync` section (schema v2; R-HA-57, Q-HA-56): `block`, the categories this node neither sends to nor takes from its HA peer, and `reason`, why.
// The section itself is never copied to the peer: a block on either node wins.

// SyncKey is the top-level key of the sync block. It is never a shared section (R-HA-57).
const SyncKey = "sync"

// SyncAll blocks every category: the same as `dmzctl ha sync off`, written in the configuration.
const SyncAll = "all"

// syncExtra are the categories that are not a section of dmzd.yml: the API tokens (R-API-23), the tunnel keys (R-HA-21) and the shared zone keys
// (Q-HA-11, the zone keys of node.yml's lan that are the same on both nodes).
var syncExtra = []string{"tokens", "keys", "zones"}

// SyncCategories are the names `sync.block` takes, `all` aside: every top-level section of dmzd.yml (not node.yml's, not schema_version, not sync
// itself) and the three categories that are not a section. A section that is not copied yet may still be blocked: the block then holds when it is.
func SyncCategories() []string {
	var out []string
	for _, k := range keySets[""] {
		if k == SyncKey {
			continue
		}
		if k == "schema_version" || inKeys(config.NodeKeys, k) {
			continue
		}
		out = append(out, k)
	}
	out = append(out, syncExtra...)
	sort.Strings(out)
	return out
}

func checkSyncBlock(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	sv, present := cfg.Get(SyncKey)
	if !present {
		return nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err(SyncKey, "needs schema_version: 2 (R-HA-57)")
	}
	d, ok := sv.(dict)
	if !ok {
		return append(errs, "sync: must be a mapping with block and reason")
	}
	for _, k := range d.Keys() {
		if !inKeys([]string{"block", "reason"}, k) {
			err("sync."+pystr(k), "unknown key")
		}
	}
	cats := SyncCategories()
	var n int
	if bv, present := d.Get("block"); present {
		list, ok := bv.([]any)
		if !ok {
			return append(errs, "sync.block: must be a list of categories ("+SyncAll+", or some of: "+strings.Join(cats, ", ")+")")
		}
		n = len(list)
		seen := map[string]bool{}
		for i, x := range list {
			p := "sync.block[" + strconv.Itoa(i) + "]"
			s, isS := x.(string)
			switch {
			case !isS:
				err(p, "must be a category name")
			case s == SyncKey:
				err(p, "sync is never copied to the peer, so it cannot be blocked")
			case inKeys(config.NodeKeys, s):
				err(p, s+" is in node.yml and is never copied to the peer")
			case s != SyncAll && !inKeys(cats, s):
				err(p, "unknown category "+strconv.Quote(s)+" ("+SyncAll+", or one of: "+strings.Join(cats, ", ")+")")
			case seen[s]:
				err(p, "listed twice")
			}
			if isS {
				seen[s] = true
			}
		}
		if seen[SyncAll] && len(list) > 1 {
			err("sync.block", SyncAll+" blocks every category: list it alone")
		}
	}
	rv, hasReason := d.Get("reason")
	r, isS := rv.(string)
	switch {
	case hasReason && !isS:
		err("sync.reason", "must be text")
	case n > 0 && strings.TrimSpace(r) == "":
		err("sync.reason", "is required with a block: say why (an upgrade, a migration), so the alert after 7 days names it")
	}
	return errs
}
