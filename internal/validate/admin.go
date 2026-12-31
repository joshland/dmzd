// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The admin overlay (schema v2; docs/dev/design/overlay-api-v2.md S1, Q-FEAT-4): a WireGuard network between the pair's nodes, one interface per path.
//
//	schema_version: 2
//	admin:
//	  enabled: true
//	  port: 51900                  # UDP; the `lan` path listens on port, the `ha` path on port+1
//	  prefix: fd5a:1c2d:3e4f::/64  # a unique-local /64 for the pair
//	  paths: [lan, ha]             # default [lan]; `ha` needs ha.enabled
//	  peer:
//	    public_key: <base64>
//	    endpoints: {lan: 192.168.1.3, ha: 10.0.0.2}   # the peer's IPv4 address on each path
//	    api_port: 8443                 # the peer's API on its overlay address (default 8443)
//	    api_token_file: /etc/dmz/peer/api.token      # a token (scope peer) made on the peer, for config sync
//	    api_cert_sha256: <hex>         # the SHA-256 of the peer API's certificate (it is self-signed)
var adminKeys = []string{"enabled", "port", "prefix", "paths", "peer"}
var adminPeerKeys = []string{"public_key", "endpoints", "api_port", "api_token_file", "api_cert_sha256"}

// wgKey is a WireGuard key: 32 bytes in base64, 44 characters ending in '='.
var wgKey = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// AdminPaths are the overlay's paths in the order of their interfaces.
var AdminPaths = []string{"lan", "ha"}

// R-OVL-1
func checkAdmin(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	if !schemaVersionOK(cfg) {
		err("schema_version", schemaVersionText(cfg))
	}
	av, has := cfg.Get("admin")
	if !has {
		return errs
	}
	if !isV2(cfg) {
		err("admin", "needs schema_version: 2")
	}
	a, ok := av.(dict)
	if !ok {
		return append(errs, "admin: must be a mapping")
	}
	for _, k := range a.Keys() {
		if !inKeys(adminKeys, k) {
			err("admin."+pystr(k), "unknown key")
		}
	}
	ev, hasEnabled := a.Get("enabled")
	others := false
	for _, k := range a.Keys() {
		if k != "enabled" {
			others = true
		}
	}
	switch {
	case ev == nil && others: // R-VAL-454: keys without enabled (absent or null) would be ignored without a word
		err("admin.enabled", "must be true or false (or remove the admin block)")
	case hasEnabled && !isBool(ev):
		err("admin.enabled", "must be true or false")
	}
	if !truthy(get(a, "enabled")) {
		return errs
	}
	if v, ok := a.Get("port"); ok {
		if n, isInt := v.(int64); !isInt || n < 1 || n > 65534 {
			err("admin.port", "must be an integer from 1 to 65534 (the ha path uses port+1)")
		}
	}
	pv, ok := a.Get("prefix")
	if !ok {
		err("admin.prefix", "is required: a unique-local /64 such as fd5a:1c2d:3e4f::/64")
	} else if p, perr := netip.ParsePrefix(pystr(pv)); perr != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 64 ||
		p.Addr() != p.Masked().Addr() || p.Addr().As16()[0]&0xfe != 0xfc {
		err("admin.prefix", "must be an IPv6 /64 network inside fc00::/7")
	}
	haOn := false
	if h, ok := get(cfg, "ha").(dict); ok {
		haOn = truthy(get(h, "enabled"))
	}
	paths := []any{"lan"}
	if v, ok := a.Get("paths"); ok {
		l, isList := v.([]any)
		if !isList || len(l) == 0 {
			err("admin.paths", "must be a non-empty list of lan and ha")
		} else {
			paths = l
		}
	}
	seen := map[string]bool{}
	for i, p := range paths {
		s, _ := p.(string)
		at := "admin.paths[" + strconv.Itoa(i) + "]"
		if !inKeys(AdminPaths, p) {
			err(at, "must be lan or ha")
		} else if seen[s] {
			err(at, "duplicate path "+s)
		}
		seen[s] = true
		if s == "ha" && !haOn {
			err(at, "the ha path needs ha.enabled")
		}
	}
	if pv, ok := a.Get("peer"); ok {
		peer, isMap := pv.(dict)
		if !isMap {
			return append(errs, "admin.peer: must be a mapping")
		}
		for _, k := range peer.Keys() {
			if !inKeys(adminPeerKeys, k) {
				err("admin.peer."+pystr(k), "unknown key")
			}
		}
		if k, ok := get(peer, "public_key").(string); !ok || !wgKey.MatchString(k) {
			err("admin.peer.public_key", "must be a WireGuard public key (44 base64 characters)")
		}
		if v, ok := peer.Get("api_port"); ok {
			if n, isInt := v.(int64); !isInt || n < 1 || n > 65535 {
				err("admin.peer.api_port", "must be an integer from 1 to 65535")
			}
		}
		if v, ok := peer.Get("api_token_file"); ok {
			if sv, isStr := v.(string); !isStr || !strings.HasPrefix(sv, "/") {
				err("admin.peer.api_token_file", "must be an absolute path")
			} else if why := secretfiles.Confine(secretfiles.KeyPeer, sv); why != "" { // R-SEC-41
				err("admin.peer.api_token_file", why)
			}
		}
		if v, ok := peer.Get("api_cert_sha256"); ok {
			if sv, isStr := v.(string); !isStr || !sha256Hex.MatchString(sv) {
				err("admin.peer.api_cert_sha256", "must be 64 hex characters")
			}
		}
		eps, isMap := get(peer, "endpoints").(dict)
		if !isMap {
			err("admin.peer.endpoints", "must be a mapping of path to the peer's IPv4 address")
			return errs
		}
		for _, k := range eps.Keys() {
			if !inKeys(AdminPaths, k) {
				err("admin.peer.endpoints."+pystr(k), "must be lan or ha")
			}
		}
		for _, p := range paths {
			s, _ := p.(string)
			if !inKeys(AdminPaths, p) {
				continue
			}
			if ip, perr := netip.ParseAddr(pystr(get(eps, s))); perr != nil || !ip.Is4() {
				err("admin.peer.endpoints."+s, "must be an IPv4 address")
			}
		}
	}
	return errs
}
