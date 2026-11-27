// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"fmt"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// `dmzctl ddns add NAME` and `dmzctl ddns remove NAME` (R-DNS-29): edit the `ddns` list of gateway.yml through the shared edit path (validate, write,
// apply; --dry-run, --no-apply), as `dhcp reserve` edits the reservations.

func addSpec() *cli.Spec {
	return &cli.Spec{Name: "add", Help: "add a name to the ddns list (edits gateway.yml, then applies)",
		Args: []*cli.Arg{{Name: "name", N: cli.One}},
		Flags: append([]*cli.Flag{
			{Names: []string{"--provider"}, Dest: "provider", Kind: cli.String, Required: true, Choices: []string{"route53", "cloudflare"}, Help: "the DNS provider"},
			{Names: []string{"--secret-file"}, Dest: "secret-file", Kind: cli.String, Help: "the credentials file in /etc/dmz/ddns/ (default /etc/dmz/ddns/<provider>.secret)"},
			{Names: []string{"--zone"}, Dest: "zone", Kind: cli.String, Help: "the provider's zone id (default: looked up from the name)"},
			{Names: []string{"--ttl"}, Dest: "ttl", Kind: cli.Int, Help: "the record TTL in seconds (default 300)"},
		}, cli.EditFlags()...), Run: runAdd}
}

func removeSpec() *cli.Spec {
	return &cli.Spec{Name: "remove", Help: "remove a name from the ddns list (edits gateway.yml, then applies; the DNS record stays)",
		Args: []*cli.Arg{{Name: "name", N: cli.One}}, Flags: cli.EditFlags(), Run: runRemove}
}

func normName(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

// ddnsList is the `ddns` list of the document, or nil when absent; anything else is refused.
func ddnsList(cfg *config.Map) ([]any, error) {
	v, ok := cfg.Get("ddns")
	if !ok || v == nil {
		return nil, nil
	}
	l, ok := v.([]any)
	if !ok {
		return nil, cli.Errorf("ddns must be a list")
	}
	return l, nil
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
		l, err := ddnsList(cfg)
		if err != nil {
			return "", err
		}
		for _, e := range l {
			if entryName(e) == name {
				return "", cli.Errorf("%s is already in the ddns list (dmzctl ddns remove %s first to change it)", name, name)
			}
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
		e.Set("secret_file", sf)
		cfg.Set("ddns", append(l, e))
		return fmt.Sprintf("ddns: added %s (%s, credentials in %s; set them with: dmzctl secret set %s)", name, prov, sf, sf), nil
	})
}

func runRemove(c *cli.Ctx, a *cli.Args) int {
	name := normName(a.Str("name"))
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		l, err := ddnsList(cfg)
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
		if len(keep) == 0 {
			cfg.Delete("ddns")
		} else {
			cfg.Set("ddns", keep)
		}
		return "ddns: removed " + name + " (its DNS record is left as it is; " + strconv.Itoa(len(keep)) + " left)", nil
	})
}
