// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// The `ddns` list (schema v2; Q-DNS-11, R-DNS-25): each item keeps one DNS name pointed at the WAN's IPv4 address. One entry form for every provider;
// the providers built are in ddnsProviders.

var (
	ddnsKeys      = []string{"provider", "name", "zone", "secret_file", "ttl"}
	ddnsProviders = []string{"route53", "cloudflare"}
	// ddnsLabel is one DNS label: letters, digits and hyphens, not starting or ending with a hyphen, 1 to 63 characters.
	ddnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	// route53Zone is a Route53 hosted zone id (upper-case letters and digits), with or without the /hostedzone/ prefix.
	route53Zone = regexp.MustCompile(`^(/hostedzone/)?[A-Z0-9]{1,32}$`)
	// cloudflareZone is a Cloudflare zone id: 32 lower-case hex digits.
	cloudflareZone = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ValidDNSName says whether s is a fully qualified host name (at least two labels, at most 253 characters, an optional trailing dot), optionally
// a wildcard record: a first label `*` before at least two more (Route53 and Cloudflare both keep `*.zone` records; report-67).
func ValidDNSName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	s = strings.TrimPrefix(s, "*.")
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !ddnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func checkDDNS(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	v, present := cfg.Get("ddns")
	if !present {
		return nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err("ddns", "needs schema_version: 2 (Q-DNS-11)")
	}
	items, ok := v.([]any)
	prefix := "ddns"
	m, isMap := v.(dict)
	if isMap && !has(m, "enabled") && !has(m, "names") { // one entry without its dash: not the map form
		isMap = false
	}
	if isMap { // the map form {enabled, names} (Q-DNS-13); the list form means enabled
		for _, k := range m.Keys() {
			if !inKeys([]string{"enabled", "names"}, k) {
				err("ddns."+pystr(k), "unknown key (the keys are enabled and names)")
			}
		}
		if e, present := m.Get("enabled"); present {
			if _, isBool := e.(bool); !isBool {
				err("ddns.enabled", "must be true or false")
			}
		}
		prefix = "ddns.names"
		n, present := m.Get("names")
		items, ok = n.([]any)
		if !present || n == nil {
			items, ok = nil, true
		}
		if !ok {
			return append(errs, "ddns.names: must be a list of entries, for example [{provider: route53, name: home.example.com, secret_file: /etc/dmz/ddns/route53.secret}]")
		}
	}
	if !ok {
		return append(errs, "ddns: must be a list of entries, for example [{provider: route53, name: home.example.com, secret_file: /etc/dmz/ddns/route53.secret}], or {enabled: true, names: [...]}")
	}
	seen := map[string]int{}
	for i, it := range items {
		at := prefix + "[" + strconv.Itoa(i) + "]"
		d, ok := it.(dict)
		if !ok {
			err(at, "must be a mapping")
			continue
		}
		for _, k := range d.Keys() {
			if !inKeys(ddnsKeys, k) {
				err(at+"."+pystr(k), "unknown key")
			}
		}
		prov, _ := get(d, "provider").(string)
		switch {
		case get(d, "provider") == nil:
			err(at+".provider", "required: "+strings.Join(ddnsProviders, ", "))
		case !inStrings(ddnsProviders, any(prov)):
			err(at+".provider", strconv.Quote(prov)+" is not built: "+strings.Join(ddnsProviders, ", ")+" (the others are planned, docs/dev/design/ddns-providers.md)")
		}
		name, _ := get(d, "name").(string)
		switch {
		case get(d, "name") == nil:
			err(at+".name", "required: the DNS name to keep at the WAN address, for example home.example.com")
		case !ValidDNSName(name):
			err(at+".name", strconv.Quote(name)+" is not a fully qualified host name (letters, digits, hyphens; at least two labels; a wildcard only as the whole first label, *.example.com)")
		default:
			key := strings.ToLower(strings.TrimSuffix(name, "."))
			if j, dup := seen[key]; dup {
				err(at+".name", name+" is already "+prefix+"["+strconv.Itoa(j)+"]: one entry per name")
			}
			seen[key] = i
		}
		if z, present := d.Get("zone"); present {
			zs, _ := z.(string)
			if prov == "route53" && !route53Zone.MatchString(zs) {
				err(at+".zone", "must be a Route53 hosted zone id, for example Z0123456789ABCDEFGHIJ (or leave it out: it is looked up from the name)")
			}
			if prov == "cloudflare" && !cloudflareZone.MatchString(zs) {
				err(at+".zone", "must be a Cloudflare zone id, 32 hex digits from the zone's Overview page (or leave it out: it is looked up from the name)")
			}
		}
		sf, isS := get(d, "secret_file").(string)
		switch {
		case get(d, "secret_file") == nil:
			err(at+".secret_file", "required, for example "+secretfiles.DirDDNS+"/"+prov+".secret")
		case !isS:
			err(at+".secret_file", "must be a path")
		default:
			if why := secretfiles.Confine(secretfiles.KeyDDNS, sf); why != "" { // R-SEC-41
				err(at+".secret_file", why)
			}
		}
		if t, present := d.Get("ttl"); present {
			n, isInt := t.(int64)
			lo := int64(30)
			if prov == "cloudflare" {
				lo = 60 // Cloudflare's lowest TTL outside Enterprise plans
			}
			if !isInt || n < lo || n > 86400 {
				err(at+".ttl", "must be seconds from "+strconv.FormatInt(lo, 10)+" to 86400 (default 300)")
			}
		}
	}
	return errs
}

// DDNSZoneOK says whether z is a zone id in the provider's form (R-DNS-25), for the migrator.
func DDNSZoneOK(provider, z string) bool {
	switch provider {
	case "route53":
		return route53Zone.MatchString(z)
	case "cloudflare":
		return cloudflareZone.MatchString(z)
	}
	return false
}

// DDNSTTLOK says whether the provider takes ttl n (R-DNS-25), for the migrator.
func DDNSTTLOK(provider string, n int) bool {
	lo := 30
	if provider == "cloudflare" {
		lo = 60
	}
	return n >= lo && n <= 86400
}
