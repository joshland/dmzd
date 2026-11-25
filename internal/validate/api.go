// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// The `api` section (schema v2; Q-API-3, R-API-14): `listen`, the IP:PORT the API's network listener binds. dmzd opens and closes the listener itself
// when the applied document changes, and the firewall admits its port on the LAN that carries the address. The address must be one of a LAN's own
// static addresses in the document (its address, a secondary, its IPv6 address): never the WAN (R-API-8), never a wildcard or a name (R-API-3).

var apiKeys = []string{"listen"}

func checkAPI(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	av, present := cfg.Get("api")
	if !present {
		return nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err("api", "needs schema_version: 2 (Q-API-3)")
	}
	d, ok := av.(dict)
	if !ok {
		return append(errs, "api: must be a mapping")
	}
	for _, k := range d.Keys() {
		if !inKeys(apiKeys, k) {
			err("api."+pystr(k), "unknown key")
		}
	}
	lv, present := d.Get("listen")
	if !present {
		return errs
	}
	s, isS := lv.(string)
	host, port, serr := net.SplitHostPort(s)
	if !isS || serr != nil {
		return append(errs, "api.listen: must be ADDRESS:PORT, for example 192.168.1.1:8443 or [fd00::1]:8443")
	}
	a, perr := netip.ParseAddr(host)
	if perr != nil || a.Zone() != "" {
		return append(errs, "api.listen: "+strconv.Quote(host)+" must be an IP address, not a name (R-API-3)")
	}
	if p, e := strconv.Atoi(port); e != nil || p < 1 || p > 65535 {
		err("api.listen", "the port must be 1 to 65535")
	}
	if a.IsUnspecified() {
		return append(errs, "api.listen: a wildcard address would answer on the WAN; give one LAN address (R-API-3)")
	}
	if !lanOwnAddrs(cfg)[a.Unmap()] {
		err("api.listen", a.String()+" is not an address of a LAN in this document; the API listens on a LAN address only (R-API-8). A management or overlay address is set with `dmzd serve --listen`")
	}
	return errs
}

// lanOwnAddrs are the static addresses of the LANs in the document: each LAN's address, its secondaries and its IPv6 address (no VIP: a VIP moves).
func lanOwnAddrs(cfg dict) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	var lans []any
	switch l := get(cfg, "lan").(type) {
	case []any:
		lans = l
	case dict:
		lans = []any{l}
	}
	addCIDR := func(v any) {
		s, ok := v.(string)
		if !ok {
			return
		}
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	for _, x := range lans {
		z, ok := x.(dict)
		if !ok {
			continue
		}
		addCIDR(get(z, "address"))
		if sec, ok := get(z, "secondary").([]any); ok {
			for _, s := range sec {
				addCIDR(s)
			}
		}
		if v6, ok := get(z, "ipv6").(dict); ok {
			addCIDR(get(v6, "address"))
		}
	}
	return out
}
