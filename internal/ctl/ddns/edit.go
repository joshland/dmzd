// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"fmt"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
)

// `dmzctl ddns add NAME`, `dmzctl ddns remove NAME`, `dmzctl ddns enable` and `dmzctl ddns disable` (R-DNS-29, Q-DNS-13): edit `ddns` in dmzd.yml
// through the shared edit path (validate, write, apply; --dry-run, --no-apply), as `dhcp reserve` edits the reservations. They write the map form
// {enabled, names}; the list form a document may still have is read as enabled.

func addSpec() *cli.Spec {
	return &cli.Spec{Name: "add", Help: "add a name to the ddns list (edits dmzd.yml, then applies)",
		Args: []*cli.Arg{{Name: "name", N: cli.One}},
		Flags: append([]*cli.Flag{
			{Names: []string{"--provider"}, Dest: "provider", Kind: cli.String, Required: true, Choices: dd.Providers(), Help: "the DNS provider (docs/admin/DDNS.md)"},
			{Names: []string{"--secret-file"}, Dest: "secret-file", Kind: cli.String, Help: "the credentials file in /etc/dmz/ddns/ (default /etc/dmz/ddns/<provider>.secret)"},
			{Names: []string{"--zone"}, Dest: "zone", Kind: cli.String, Help: "the provider's zone id (default: looked up from the name)"},
			{Names: []string{"--ttl"}, Dest: "ttl", Kind: cli.Int, Help: "the record TTL in seconds (default 300)"},
			{Names: []string{"--option"}, Dest: "option", Kind: cli.Append, Metavar: "KEY=VALUE", Help: "a provider setting, e.g. server=members.dyndns.org (repeatable)"},
		}, cli.EditFlags()...), Run: runAdd}
}

func switchSpec(name string, on bool) *cli.Spec {
	help := "turn dynamic DNS on: the names are kept at the WAN address again (edits dmzd.yml, then applies)"
	if !on {
		help = "turn dynamic DNS off: the names stay in dmzd.yml, nothing is sent, the timer is removed (edits dmzd.yml, then applies)"
	}
	return &cli.Spec{Name: name, Help: help, Flags: cli.EditFlags(), Run: func(c *cli.Ctx, a *cli.Args) int { return runSwitch(c, a, on) }}
}

// runSwitch sets ddns.enabled (Q-DNS-13); the same setting again is "no change".
func runSwitch(c *cli.Ctx, a *cli.Args, on bool) int {
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		l, was, err := ddnsDoc(cfg)
		if err != nil {
			return "", err
		}
		if len(l) == 0 {
			return "", cli.Errorf("no ddns names in dmzd.yml: add one first (dmzctl ddns add NAME --provider route53|cloudflare)")
		}
		if was == on { // already so: "no change" (a list form that means on is left as it is)
			return "", nil
		}
		setDDNS(cfg, l, on)
		if on {
			return fmt.Sprintf("ddns: on (%d names; they are sent once this apply is done)", len(l)), nil
		}
		return fmt.Sprintf("ddns: off (%d names kept, nothing sent; dmzctl ddns enable turns it on again)", len(l)), nil
	})
}

func removeSpec() *cli.Spec {
	return &cli.Spec{Name: "remove", Help: "remove a name from the ddns list (edits dmzd.yml, then applies; the DNS record stays)",
		Args: []*cli.Arg{{Name: "name", N: cli.One}}, Flags: cli.EditFlags(), Run: runRemove}
}

func normName(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

// ddnsDoc is the names of `ddns` and its switch: the list form (enabled), the map form {enabled, names}, or nothing; anything else is refused.
func ddnsDoc(cfg *config.Map) ([]any, bool, error) {
	v, ok := cfg.Get("ddns")
	if !ok || v == nil {
		return nil, true, nil
	}
	switch d := v.(type) {
	case []any:
		return d, true, nil
	case *config.Map:
		on := true
		if e, ok := d.Get("enabled"); ok {
			b, isBool := e.(bool)
			if !isBool {
				return nil, false, cli.Errorf("ddns.enabled must be true or false")
			}
			on = b
		}
		n, _ := d.Get("names")
		if n == nil {
			return nil, on, nil
		}
		l, ok := n.([]any)
		if !ok {
			return nil, false, cli.Errorf("ddns.names must be a list")
		}
		return l, on, nil
	}
	return nil, false, cli.Errorf("ddns must be a list or {enabled, names}")
}

// setDDNS writes the map form; no names left takes the `ddns` key away.
func setDDNS(cfg *config.Map, names []any, on bool) {
	if len(names) == 0 {
		cfg.Delete("ddns")
		return
	}
	d := config.NewMap()
	d.Set("enabled", on)
	d.Set("names", names)
	cfg.Set("ddns", d)
}

func entryName(e any) string {
	m, ok := e.(*config.Map)
	if !ok {
		return ""
	}
	v, _ := m.Get("name")
	s, _ := v.(string)
	return normName(s)
}

func runAdd(c *cli.Ctx, a *cli.Args) int {
	name := normName(a.Str("name"))
	prov := a.Str("provider")
	sf := a.Str("secret-file")
	if sf == "" {
		sf = "/etc/dmz/ddns/" + prov + ".secret"
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		l, on, err := ddnsDoc(cfg)
		if err != nil {
			return "", err
		}
		e := config.NewMap()
		e.Set("provider", prov)
		e.Set("name", name)
		if z := a.Str("zone"); z != "" {
			e.Set("zone", z)
		}
		if a.Has("ttl") {
			e.Set("ttl", int64(a.Int("ttl")))
		}
		if opts := a.List("option"); len(opts) > 0 {
			om := config.NewMap()
			for _, kv := range opts {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || k == "" || v == "" {
					return "", cli.Errorf("--option %q: use KEY=VALUE", kv)
				}
				om.Set(k, v)
			}
			e.Set("options", om)
		}
		e.Set("secret_file", sf)
		for _, x := range l {
			if entryName(x) != name {
				continue
			}
			if same(x, e) { // the same entry again (a script run twice): nothing to do, the edit prints "no change"
				return "", nil
			}
			return "", cli.Errorf("%s is already in the ddns list with other settings (dmzctl ddns remove %s first to change it)", name, name)
		}
		setDDNS(cfg, append(l, e), on)
		off := ""
		if !on {
			off = "; dynamic DNS is off: dmzctl ddns enable"
		}
		return fmt.Sprintf("ddns: added %s (%s, credentials in %s; set them with: dmzctl secret set %s%s)", name, prov, sf, sf, off), nil
	})
}

func runRemove(c *cli.Ctx, a *cli.Args) int {
	name := normName(a.Str("name"))
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		l, on, err := ddnsDoc(cfg)
		if err != nil {
			return "", err
		}
		var keep []any
		for _, e := range l {
			if entryName(e) != name {
				keep = append(keep, e)
			}
		}
		if len(keep) == len(l) {
			return "", cli.Errorf("%s is not in the ddns list", name)
		}
		setDDNS(cfg, keep, on)
		return "ddns: removed " + name + " (its DNS record is left as it is; " + strconv.Itoa(len(keep)) + " left)", nil
	})
}

// same says whether the listed entry x has exactly the keys and values of e (the name compared normalised).
func same(x any, e *config.Map) bool {
	m, ok := x.(*config.Map)
	if !ok || m.Len() != e.Len() {
		return false
	}
	for _, k := range e.Keys() {
		a, _ := m.Get(k)
		b, _ := e.Get(k)
		if k == "name" {
			as, _ := a.(string)
			if normName(as) != b {
				return false
			}
			continue
		}
		if am, ok := a.(*config.Map); ok {
			bm, _ := b.(*config.Map)
			if bm == nil || am.Len() != bm.Len() {
				return false
			}
			for _, ok := range bm.Keys() {
				x, _ := am.Get(ok)
				y, _ := bm.Get(ok)
				if fmt.Sprint(x) != fmt.Sprint(y) {
					return false
				}
			}
			continue
		}
		if fmt.Sprint(a) != fmt.Sprint(b) {
			return false
		}
	}
	return true
}
