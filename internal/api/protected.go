// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Protected keys (R-SEC-39, Q-SEC-2): a change to one of these decides where a secret goes or who a node trusts, so an apply that makes it needs the `admin` scope.
// A key is protected when it is in admin.peer (the peer's public key, endpoints, port, token file and certificate pin), is ha.peer or ha.peer_key (the HA peer
// and its pinned node key), is the tunnel broker's url (wan.ipv6.tunnel.update.url), or is named `*_file` anywhere in the document.

// ScopeError is an apply refused because it changes protected keys and the caller's scope is below admin.
type ScopeError struct {
	Scope string
	Keys  []string
}

func (e *ScopeError) Error() string {
	return fmt.Sprintf("the scope %s may not change %s: a change to the HA peer, the overlay peer keys and endpoints, the tunnel broker URL, the Loki URL, the peer or remote_id of an IPsec tunnel, sysctl.dangerous, the provider or options of a dynamic DNS name, or a *_file key needs the admin scope", e.Scope, strings.Join(e.Keys, ", "))
}

// NodeWriteError is an apply that asked for node.yml to be rewritten from anywhere but root on the box (R-CFG-60).
type NodeWriteError struct {
	Keys []string // the node keys the caller may not change (Q-WEB-16); empty: any
}

func (e *NodeWriteError) Error() string {
	if len(e.Keys) > 0 {
		return "this user may not change " + strings.Join(e.Keys, ", ") + " (node.yml): the hostname needs the apply role, the WAN and the VIPs an administrator, every other node key root on the box"
	}
	return "node_writable is accepted only from root on the box (the unix socket): node.yml holds this node's own keys"
}

func isProtected(path string) bool {
	switch {
	case path == "admin.peer" || strings.HasPrefix(path, "admin.peer."):
		return true
	case path == "ha.peer" || path == "ha.peer_key":
		return true
	case path == "wan.ipv6.tunnel.update.url", path == "logging.ship.loki.url": // where a stored credential is sent
		return true
	case path == "sysctl.dangerous" || strings.HasPrefix(path, "sysctl.dangerous."): // R-SEC-60: kernel settings that override the renderer
		return true
	case strings.HasPrefix(path, "ipsec.tunnels[") && (strings.HasSuffix(path, "].peer") || strings.HasSuffix(path, "].remote_id")): // R-SEC-39: where a tunnel's key is offered
		return true
	case (strings.HasPrefix(path, "ddns[") || strings.HasPrefix(path, "ddns.")) && (strings.HasSuffix(path, ".provider") || strings.Contains(path, ".options")):
		return true // where the entry's credential is sent
	}
	last := path[strings.LastIndexByte(path, '.')+1:]
	if i := strings.IndexByte(last, '['); i >= 0 {
		last = last[:i]
	}
	return strings.HasSuffix(last, "_file")
}

// protectedLeaves flattens a parsed document to the protected leaves (dotted path, lists by index) and their values.
func protectedLeaves(doc any) map[string]string {
	out := map[string]string{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case *config.Map:
			for _, k := range x.Keys() {
				val, _ := x.Get(k)
				p := fmt.Sprint(k)
				if path != "" {
					p = path + "." + p
				}
				walk(p, val)
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		default:
			if path != "" && isProtected(path) {
				out[path] = fmt.Sprintf("%T:%v", v, v)
			}
		}
	}
	walk("", doc)
	return out
}

// ProtectedChanges names the protected keys whose value differs between two documents (added, removed or changed), sorted. An old document that is empty or does not
// parse counts as having none of them, so every protected key of the new one is a change.
func ProtectedChanges(oldDoc, newDoc []byte) ([]string, error) {
	nv, err := config.Parse(newDoc)
	if err != nil {
		return nil, err
	}
	var ol map[string]string
	if ov, err := config.Parse(oldDoc); err == nil {
		ol = protectedLeaves(ov)
	}
	nl := protectedLeaves(nv)
	var keys []string
	for k, v := range nl {
		if o, ok := ol[k]; !ok || o != v {
			keys = append(keys, k)
		}
	}
	for k := range ol {
		if _, ok := nl[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// checkProtected refuses an apply of doc that changes protected keys of the document on disk when the caller's scope is below admin.
func (s *Service) checkProtected(scope string, doc []byte) error {
	if allows(scope, "admin") {
		return nil
	}
	old, _ := config.ReadFile(s.configPath())
	keys, err := ProtectedChanges(old, doc)
	if err != nil {
		return nil // prepare has parsed the document already; a failure here is not this check's to report
	}
	if len(keys) > 0 {
		return &ScopeError{Scope: scope, Keys: keys}
	}
	return nil
}
