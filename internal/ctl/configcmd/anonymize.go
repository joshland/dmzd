// SPDX-License-Identifier: GPL-2.0-only

package configcmd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/anon"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The anonymized export (R-CLI-118, Q-CLI-27): a portable document a user can send with a field report or as an example. Values are rewritten,
// never keys (a host named "dns" must not rename the dns: key); the anonymizer keeps what a configuration needs to stay valid (KeepHost, as
// migrate scrub does), and the result is refused when a raw identifier is left.

// freeKeys are the keys whose value is prose: each text becomes descr-N, the same text the same pseudonym.
var freeKeys = map[string]bool{"comment": true, "description": true, "descr": true, "reason": true, "note": true, "notes": true}

// nameKeys are the keys whose value is an identity whatever it looks like.
var nameKeys = map[string]bool{"hostname": true, "username": true, "user": true, "local_id": true, "remote_id": true, "email": true, "contact": true}

var reDNSName = regexp.MustCompile(`^(?i)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.[a-z]{2,63}\.?$`)

// anonymizeDoc rewrites the values of doc in place; it returns the replaced names and texts (pseudonym -> original) for --keep-map, and the kinds
// of raw identifiers left in a value (a defect: the export is then refused).
func anonymizeDoc(doc *config.Map, strict bool) (map[string]string, []string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	a := anon.New(key, strict)
	a.KeepHost()
	// A DNS name keeps being one, under its parent's pseudonym: example.net -> dom-1.example (a reserved top-level domain, RFC 2606),
	// nas.home.example.net -> name-3.name-2.dom-1.example. The top level alone is never a name.
	dns := map[string]string{}
	var addDNS func(s string) string
	addDNS = func(s string) string {
		s = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(s), "."), "*.")
		if p, ok := dns[s]; ok {
			return p
		}
		labels := strings.Split(s, ".")
		var p string
		if len(labels) <= 2 {
			p = fmt.Sprintf("dom-%d.example", a.NameCount()+1)
		} else {
			parent := addDNS(strings.Join(labels[1:], "."))
			p = fmt.Sprintf("name-%d.%s", a.NameCount()+1, parent)
		}
		dns[s] = p
		a.AddNameAs(s, p)
		return p
	}
	var collect func(k string, v any, path []string)
	collect = func(k string, v any, path []string) {
		switch x := v.(type) {
		case *config.Map:
			for _, kk := range x.Keys() {
				vv, _ := x.Get(kk)
				collect(fmt.Sprint(kk), vv, append(path, fmt.Sprint(kk)))
			}
		case []any:
			for _, e := range x {
				collect(k, e, path)
			}
		case string:
			s := strings.TrimSpace(x)
			switch {
			case s == "" || freeKeys[k]:
			case nameKeys[k]:
				if strings.Contains(s, "@") {
					user, dom, _ := strings.Cut(s, "@")
					a.AddName(user)
					addDNS(dom)
				} else if reDNSName.MatchString(strings.TrimPrefix(s, "*.")) && strings.Contains(s, ".") {
					addDNS(s)
				} else if _, err := netip.ParseAddr(s); err != nil {
					a.AddName(s)
				}
			case k == "name" && inPeers(path):
				a.AddName(s) // a VPN peer is often a person
			case strings.Contains(s, "://"):
				if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
					if _, err := netip.ParseAddr(u.Hostname()); err != nil {
						addDNS(u.Hostname())
					}
					if u.User != nil {
						a.AddName(u.User.Username())
					}
				}
			case reDNSName.MatchString(strings.TrimPrefix(s, "*.")) && strings.Contains(s, "."):
				addDNS(s)
			case strings.Contains(s, "@") && reDNSName.MatchString(s[strings.LastIndex(s, "@")+1:]):
				a.AddName(s[:strings.LastIndex(s, "@")])
				addDNS(s[strings.LastIndex(s, "@")+1:])
			}
		}
	}
	collect("", doc, nil)
	texts := map[string]string{}
	descr := func(s string) string {
		if p, ok := texts[s]; ok {
			return p
		}
		p := fmt.Sprintf("descr-%d", len(texts)+1)
		texts[s] = p
		return p
	}
	var rewrite func(k string, v any) any
	rewrite = func(k string, v any) any {
		switch x := v.(type) {
		case *config.Map:
			for _, kk := range x.Keys() {
				vv, _ := x.Get(kk)
				x.Set(kk, rewrite(fmt.Sprint(kk), vv))
			}
			return x
		case []any:
			for i, e := range x {
				x[i] = rewrite(k, e)
			}
			return x
		case string:
			if freeKeys[k] && strings.TrimSpace(x) != "" {
				return descr(x)
			}
			if k == "public_key" || k == "peer_public_key" { // a WireGuard key names a device: a keyed pseudonym that is still a key
				h := hmac.New(sha256.New, key)
				h.Write([]byte(x))
				return base64.StdEncoding.EncodeToString(h.Sum(nil))
			}
			return a.Text(x)
		}
		return v
	}
	rewrite("", doc)
	out := a.Names()
	for t, p := range texts {
		out[p] = t
	}
	seen := map[string]bool{}
	valueLeaks(doc, a, seen)
	var leaks []string
	for l := range seen {
		leaks = append(leaks, l)
	}
	sort.Strings(leaks)
	return out, leaks, nil
}

// inPeers says whether a path is inside a list of VPN peers (vpn.<group>.tunnels[].peers[] or a peers list anywhere).
func inPeers(path []string) bool {
	for _, p := range path {
		if p == "peers" {
			return true
		}
	}
	return false
}

// valueLeaks walks the rewritten values and lists the kinds of raw identifiers still in any of them ("name", "ip", "mac"), each once: never a value.
func valueLeaks(v any, a *anon.Anonymizer, seen map[string]bool) {
	switch x := v.(type) {
	case *config.Map:
		for _, k := range x.Keys() {
			vv, _ := x.Get(k)
			valueLeaks(vv, a, seen)
		}
	case []any:
		for _, e := range x {
			valueLeaks(e, a, seen)
		}
	case string:
		for _, l := range a.Leaks(x) {
			seen[l] = true
		}
	}
}
