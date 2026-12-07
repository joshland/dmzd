// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"regexp"
	"strconv"
	"strings"

	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// The `ddns` list (schema v2; Q-DNS-11, R-DNS-25): each item keeps one DNS name pointed at the WAN's IPv4 address. One entry form for every provider;
// the providers built are in ddnsProviders.

var (
	ddnsKeys = []string{"provider", "name", "zone", "secret_file", "ttl", "options"}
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
		ddnsProviders := dd.Providers()
		switch {
		case get(d, "provider") == nil:
			err(at+".provider", "required: "+strings.Join(ddnsProviders, ", "))
		case !inStrings(ddnsProviders, any(prov)):
			err(at+".provider", strconv.Quote(prov)+" is not built: "+strings.Join(ddnsProviders, ", ")+" (the others are listed in docs/dev/design/ddns-providers.md)")
		}
		spec, _ := dd.Lookup(prov)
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
			if spec != nil {
				checkSpecZone(err, at, spec, zs, name)
			}
		} else if spec != nil && spec.Zone == dd.ZoneRequired {
			err(at+".zone", "required for "+prov+": "+spec.ZoneHelp)
		}
		if spec != nil {
			checkSpecName(err, at, spec, name)
			checkSpecOptions(err, at, spec, d)
		} else if _, present := d.Get("options"); present {
			err(at+".options", "is not used by "+prov)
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
			if spec != nil {
				lo = int64(spec.TTLMinOrDefault())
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
	if spec, ok := dd.Lookup(provider); ok {
		switch spec.Zone {
		case dd.ZoneRequired:
			return ValidDNSName(z) && !strings.HasPrefix(z, "*")
		case dd.ZoneOptional:
			return spec.ZoneRe == nil || spec.ZoneRe.MatchString(z)
		}
		return false
	}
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
	if spec, ok := dd.Lookup(provider); ok {
		lo = spec.TTLMinOrDefault()
	}
	return n >= lo && n <= 86400
}

// checkSpecZone checks `zone` of a provider on the common interface (R-DNS-32): a zone is not used, a domain name the entry's name is inside, or a
// provider's own id form.
func checkSpecZone(err func(path, text string), at string, spec *dd.Spec, zs, name string) {
	switch spec.Zone {
	case dd.ZoneNone:
		err(at+".zone", "is not used by "+spec.Name)
	case dd.ZoneRequired:
		z := strings.ToLower(strings.TrimSuffix(zs, "."))
		if !ValidDNSName(zs) || strings.HasPrefix(zs, "*") {
			err(at+".zone", "must be "+spec.ZoneHelp)
		} else if n := strings.ToLower(strings.TrimSuffix(name, ".")); n != z && !strings.HasSuffix(n, "."+z) {
			err(at+".zone", "the name "+name+" is not inside the zone "+zs)
		}
	case dd.ZoneOptional:
		if spec.ZoneRe != nil && !spec.ZoneRe.MatchString(zs) {
			err(at+".zone", "must be "+spec.ZoneHelp+" (or leave it out: it is looked up from the name)")
		}
	}
}

func checkSpecName(err func(path, text string), at string, spec *dd.Spec, name string) {
	if spec.NameSuffix != "" && name != "" && ValidDNSName(name) && !strings.HasSuffix(strings.ToLower(strings.TrimSuffix(name, ".")), spec.NameSuffix) {
		err(at+".name", spec.Name+" keeps only names under "+strings.TrimPrefix(spec.NameSuffix, "."))
	}
}

// checkSpecOptions checks the `options` mapping of an entry against the provider's spec: only its keys, text values, the required ones, and its own check.
func checkSpecOptions(err func(path, text string), at string, spec *dd.Spec, d dict) {
	o, present := d.Get("options")
	opt := map[string]string{}
	if present {
		m, ok := o.(dict)
		if !ok {
			err(at+".options", "must be a mapping")
			return
		}
		for _, k := range m.Keys() {
			var known *dd.Opt
			for i := range spec.Options {
				if inKeys([]string{spec.Options[i].Key}, k) {
					known = &spec.Options[i]
				}
			}
			v, _ := m.Get(k)
			vs, isStr := v.(string)
			switch {
			case known == nil:
				err(at+".options."+pystr(k), "unknown option of "+spec.Name+optionList(spec))
			case !isStr || vs == "":
				err(at+".options."+pystr(k), "must be text")
			default:
				opt[known.Key] = vs
			}
		}
	}
	for _, op := range spec.Options {
		if op.Required && opt[op.Key] == "" && !hasOption(d, op.Key) {
			err(at+".options."+op.Key, "required for "+spec.Name+": "+op.Help)
		}
	}
	if spec.Check != nil && len(opt) > 0 {
		if why := spec.Check(opt); why != "" {
			err(at+".options", why)
		}
	}
}

func hasOption(d dict, key string) bool {
	if m, ok := get(d, "options").(dict); ok {
		_, set := m.Get(key)
		return set
	}
	return false
}

func optionList(spec *dd.Spec) string {
	if len(spec.Options) == 0 {
		return " (it has no options)"
	}
	var ks []string
	for _, o := range spec.Options {
		ks = append(ks, o.Key)
	}
	return " (the options are " + strings.Join(ks, ", ") + ")"
}
