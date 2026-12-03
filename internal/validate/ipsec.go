// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

// The top-level `ipsec` section (schema 2; R-IPSEC-3, R-IPSEC-4, Q-VPN-3 option A). This checks the shape of the document: it does not look at the files named
// (a later requirement does that at apply time) and it does not decide the allocation of interfaces (planned, ipsec.md).

var (
	ipsecTunnelKeys = []string{"name", "peer", "local", "local_id", "remote_id", "auth", "ike", "esp", "weak_override", "local_networks", "peer_networks", "namespace", "inbound"}
	// reIPsecName is a tunnel name: the XFRM interface is xfrm-<name>, and an interface name has 15 characters at most.
	reIPsecName = regexp.MustCompile(`\A[a-z][a-z0-9-]{0,9}\z`)
	reDNSName   = regexp.MustCompile(`\A[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z`)
	// weakProposal matches the suites the spec's proposal rule refuses without an override: DES, 3DES, MODP below 2048, SHA-1 and MD5.
	weakProposal = regexp.MustCompile(`(?i)(^|[-_])(des|3des|md5|sha1|modp768|modp1024|modp1536|sha1_160)([-_]|$)`)
)

func checkIPsec(cfg dict) []string {
	if !has(cfg, "ipsec") {
		return nil
	}
	var errs []string
	err := func(p, text string) { errs = append(errs, "ipsec"+p+": "+text) }
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err("", "needs schema_version: 2 (Q-VPN-3)")
	}
	sec, ok := get(cfg, "ipsec").(dict)
	if !ok {
		return append(errs, "ipsec: must be a mapping")
	}
	for _, k := range sec.Keys() {
		if s, _ := k.(string); s != "tunnels" {
			err("."+pystr(k), "unknown key")
		}
	}
	list, ok := get(sec, "tunnels").([]any)
	if has(sec, "tunnels") && !ok {
		err(".tunnels", "must be a list")
		return errs
	}
	haOn, _ := get(cfg, "ha").(dict)
	haEnabled := haOn != nil && truthy(get(haOn, "enabled"))
	shared := false
	if haOn != nil {
		if w, ok := get(haOn, "wan").(dict); ok {
			shared = truthy(get(w, "shared"))
		}
	}
	names := map[string]bool{}
	type claim struct {
		tunnel string
		net    netip.Prefix
	}
	byNS := map[string][]claim{}
	for i, tv := range list {
		p := fmt.Sprintf(".tunnels[%d]", i)
		t, ok := tv.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		for _, k := range t.Keys() {
			if !inKeys(ipsecTunnelKeys, k) {
				err(p+"."+pystr(k), "unknown key")
			}
		}
		name, _ := get(t, "name").(string)
		switch {
		case !has(t, "name"):
			err(p+".name", "is required")
		case !reIPsecName.MatchString(name) || isReserved(name):
			err(p+".name", "invalid tunnel name "+reprStr(pystr(get(t, "name")))+" (lowercase letters, digits and hyphen, 1 to 10 characters, starting with a letter, not a reserved word)")
		case names[name]:
			err(p+".name", "'"+name+"' is already used by another IPsec tunnel")
		default:
			names[name] = true
		}
		if peer, ok := get(t, "peer").(string); !has(t, "peer") {
			err(p+".peer", "is required")
		} else if !ok || (!isAddr(peer) && !reDNSName.MatchString(peer)) {
			err(p+".peer", "must be an address or a DNS name")
		}
		switch local := getd(t, "local", "node"); {
		case !isStr(local, "node", "vip", "wan"):
			err(p+".local", "must be node, vip or wan")
		case isStr(local, "vip") && !haEnabled:
			err(p+".local", "vip needs ha.enabled: true")
		case isStr(local, "wan") && !shared:
			err(p+".local", "wan needs a shared-WAN pair (ha.wan.shared: true)")
		}
		for _, k := range []string{"local_id", "remote_id", "weak_override"} {
			if has(t, k) {
				if s, ok := get(t, k).(string); !ok || s == "" {
					err(p+"."+k, "must be a non-empty string")
				}
			}
		}
		ipsecAuth(t, p, err)
		weak := ""
		if has(t, "weak_override") {
			weak, _ = get(t, "weak_override").(string)
		}
		for _, k := range []string{"ike", "esp"} {
			if !has(t, k) {
				continue
			}
			var props []any
			switch v := get(t, k).(type) {
			case string:
				props = []any{v}
			case []any:
				props = v
			default:
				err(p+"."+k, "must be a proposal or a list of proposals")
				continue
			}
			if len(props) == 0 {
				err(p+"."+k, "must not be empty")
			}
			for _, pv := range props {
				s, ok := pv.(string)
				switch {
				case !ok || s == "":
					err(p+"."+k, "a proposal is a non-empty string")
				case weakProposal.MatchString(s) && weak != s:
					err(p+"."+k, "'"+s+"' is a weak suite (DES, 3DES, MD5, SHA-1, MODP below 2048); name it in weak_override to use it anyway")
				}
			}
		}
		ns, _ := get(t, "namespace").(string)
		if has(t, "namespace") && (!reNS.MatchString(ns) || isReserved(ns)) {
			err(p+".namespace", "invalid namespace name "+reprStr(pystr(get(t, "namespace")))+" (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)")
		}
		local := ipsecNets(t, "local_networks", p, err)
		peer := ipsecNets(t, "peer_networks", p, err)
		for _, a := range local {
			for _, b := range peer {
				if a.Overlaps(b) {
					err(p+".peer_networks", b.String()+" overlaps local_networks "+a.String())
				}
			}
		}
		for _, b := range peer {
			for _, c := range byNS[ns] {
				if c.net.Overlaps(b) {
					err(p+".peer_networks", b.String()+" overlaps "+c.net.String()+" of tunnel '"+c.tunnel+"' in the same namespace")
				}
			}
		}
		for _, b := range peer {
			byNS[ns] = append(byNS[ns], claim{name, b})
		}
		if has(t, "inbound") {
			inb, ok := get(t, "inbound").(dict)
			if !ok {
				err(p+".inbound", "must be a mapping")
				continue
			}
			for _, k := range inb.Keys() {
				if !inKeys(inboundKeys, k) {
					err(p+".inbound."+pystr(k), "unknown key")
				}
			}
			if has(inb, "default") && !isStr(get(inb, "default"), "allow", "deny") {
				err(p+".inbound.default", "must be 'allow' or 'deny'")
			}
		}
	}
	return errs
}

func isAddr(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

// ipsecAuth checks that `auth` is a pre-shared key file, or a certificate, key and CA; every value an absolute path (a secret is never inline).
func ipsecAuth(t dict, p string, err func(string, string)) {
	if !has(t, "auth") {
		err(p+".auth", "is required")
		return
	}
	a, ok := get(t, "auth").(dict)
	if !ok {
		err(p+".auth", "must be a mapping")
		return
	}
	for _, k := range a.Keys() {
		if !inKeys([]string{"psk_file", "cert", "key", "ca"}, k) {
			err(p+".auth."+pystr(k), "unknown key")
		}
	}
	for _, k := range []string{"psk_file", "cert", "key", "ca"} {
		if has(a, k) {
			if s, ok := get(a, k).(string); !ok || !path.IsAbs(s) {
				err(p+".auth."+k, "must be an absolute file path (a secret is never written inline)")
			}
		}
	}
	psk := has(a, "psk_file")
	cert := has(a, "cert") || has(a, "key") || has(a, "ca")
	switch {
	case psk && cert:
		err(p+".auth", "is psk_file or cert, key and ca, not both")
	case !psk && !(has(a, "cert") && has(a, "key") && has(a, "ca")):
		err(p+".auth", "needs psk_file, or all of cert, key and ca")
	}
}

// ipsecNets reads a non-empty list of strict IPv4 networks.
func ipsecNets(t dict, key, p string, err func(string, string)) []netip.Prefix {
	v, ok := get(t, key).([]any)
	if !has(t, key) {
		err(p+"."+key, "is required")
		return nil
	}
	if !ok || len(v) == 0 {
		err(p+"."+key, "must be a non-empty list of IPv4 networks")
		return nil
	}
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, nv := range v {
		r := parseNet4(nv)
		if r.err != "" {
			err(p+"."+key, strings.TrimSpace(r.err))
			continue
		}
		if seen[r.v] {
			err(p+"."+key, r.v.String()+" is listed twice")
			continue
		}
		seen[r.v] = true
		out = append(out, r.v)
	}
	return out
}
