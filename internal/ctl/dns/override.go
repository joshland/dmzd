// SPDX-License-Identifier: GPL-2.0-only

package dns

import (
	"fmt"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// dataPlanPath is the plan file of the dnsdist data (R-DNS-6).
const dataPlanPath = "/etc/dmz/dns-overrides.lua"

func fq(n string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(n)), ".") }

func parseAddr(v string) (string, error) {
	a, err := validate.ParseAddr(v)
	if err != nil {
		return "", cli.Errorf("%s: %v", v, err)
	}
	return a.String(), nil
}

func strs(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// overrides is cfg.dns.overrides, created when absent (Python setdefault); dns is its parent.
func overrides(cfg *config.Map) (dns, ov *config.Map, err error) {
	if dns, err = sub(cfg, "dns"); err != nil {
		return
	}
	ov, err = sub(dns, "overrides")
	return
}

func sub(m *config.Map, key string) (*config.Map, error) {
	v, ok := m.Get(key)
	if !ok {
		n := config.NewMap()
		m.Set(key, n)
		return n, nil
	}
	d, ok := v.(*config.Map)
	if !ok {
		return nil, cli.Errorf("%s must be a mapping", key)
	}
	return d, nil
}

// removeKey drops parent[child][key]: config.Map has no delete, so the child is rebuilt without the key.
func removeKey(parent *config.Map, child string, key string) {
	v, _ := parent.Get(child)
	old := v.(*config.Map)
	n := config.NewMap()
	for _, k := range old.Keys() {
		if k == key {
			continue
		}
		e, _ := old.Get(k)
		n.Set(k, e)
	}
	parent.Set(child, n)
}

func listOf(m *config.Map, key string) []any {
	v, _ := m.Get(key)
	l, _ := v.([]any)
	return l
}

func entryName(e any, key string) (string, bool) {
	m, ok := e.(*config.Map)
	if !ok {
		return "", false
	}
	v, _ := m.Get(key)
	s, ok := v.(string)
	return fq(s), ok
}

// upsert replaces the entry of the same name in place, else appends.
func upsert(ov *config.Map, listKey, nameKey, name string, entry *config.Map) {
	l := listOf(ov, listKey)
	for i, e := range l {
		if n, ok := entryName(e, nameKey); ok && n == name {
			l[i] = entry
			return
		}
	}
	ov.Set(listKey, append(l, entry))
}

// removeEntry removes the entry of that name; an emptied list removes the key (R-CLI-22).
func removeEntry(cfg *config.Map, listKey, nameKey, name, what string) error {
	dns, ov, err := overrides(cfg)
	if err != nil {
		return err
	}
	l := listOf(ov, listKey)
	var keep []any
	for _, e := range l {
		if n, ok := entryName(e, nameKey); !ok || n != name {
			keep = append(keep, e)
		}
	}
	if len(keep) == len(l) {
		return cli.Errorf("no %s override '%s' (dmzctl dns override list)", what, name)
	}
	if len(keep) == 0 {
		removeKey(dns, "overrides", listKey)
	} else {
		ov.Set(listKey, keep)
	}
	return nil
}

// expiryFor reads --for (R-CLI-38) before anything changes; 0 means none. A dry run changes nothing, so it takes no expiry.
func expiryFor(a *cli.Args) (time.Duration, error) {
	if a.Str("for") == "" {
		return 0, nil
	}
	if a.Bool("dry-run") {
		return 0, cli.Errorf("--for and --dry-run do not go together: a dry run changes nothing")
	}
	return expiry.ParseFor(a.Str("for"))
}

// recordExpiry sets the deadline of an override that was just saved (rc 0), or ends an earlier one when this change has none (R-CLI-38).
func recordExpiry(c *cli.Ctx, rc int, kind, target string, d time.Duration) int {
	if rc != 0 {
		return rc
	}
	st := expiry.Store{Path: c.RP(paths.ExpiryFile)}
	if d > 0 {
		e, err := st.Set(kind, target, c.Now(), d)
		if err != nil {
			return c.Failf("the override is saved, but its expiry could not be recorded: %v", err)
		}
		c.Println("the override is removed again: " + expiry.Left(e, c.Now()))
		return 0
	}
	if _, err := st.Cancel(kind, target); err != nil {
		c.Println("warning: could not clear the earlier expiry: " + err.Error())
	}
	return 0
}

// R-DNS-19: dns override edits dns.overrides through the common edit path, then reloads live
func runHostAdd(c *cli.Ctx, a *cli.Args) int {
	name := fq(a.Str("name"))
	forD, ferr := expiryFor(a)
	if ferr != nil {
		return c.Fail(ferr)
	}
	var addrs []string
	for _, v := range a.List("address") {
		s, err := parseAddr(v)
		if err != nil {
			return c.Fail(err)
		}
		addrs = append(addrs, s)
	}
	rc := cli.EditWith(c, a, func(cfg *config.Map) (string, error) {
		_, ov, err := overrides(cfg)
		if err != nil {
			return "", err
		}
		e := config.NewMap()
		e.Set("name", name)
		if len(addrs) == 1 {
			e.Set("address", addrs[0])
		} else {
			e.Set("address", strs(addrs))
		}
		if only := a.List("only"); len(only) > 0 {
			e.Set("only", strs(only))
		}
		upsert(ov, "hosts", "name", name, e)
		return fmt.Sprintf("host override %s -> %s", name, strings.Join(addrs, ", ")), nil
	}, liveApply)
	return recordExpiry(c, rc, expiry.DNSHost, name, forD)
}

func runHostRm(c *cli.Ctx, a *cli.Args) int {
	name := fq(a.Str("name"))
	rc := cli.EditWith(c, a, func(cfg *config.Map) (string, error) {
		if err := removeEntry(cfg, "hosts", "name", name, "host"); err != nil {
			return "", err
		}
		return "removed host override " + name, nil
	}, liveApply)
	return recordExpiry(c, rc, expiry.DNSHost, name, 0)
}

func runZoneAdd(c *cli.Ctx, a *cli.Args) int {
	var given []string
	for _, f := range []string{"forward", "block", "address"} {
		if a.Has(f) {
			given = append(given, f)
		}
	}
	if len(given) > 1 { // argparse's mutually exclusive group
		fmt.Fprintf(c.Stderr, "%s: error: argument --%s: not allowed with argument --%s\n", strings.Join(a.Path, " "), given[1], given[0])
		return 2
	}
	zone := fq(a.Str("zone"))
	forD, ferr := expiryFor(a)
	if ferr != nil {
		return c.Fail(ferr)
	}
	e := config.NewMap()
	e.Set("zone", zone)
	switch {
	case len(a.List("forward")) > 0:
		var fw []string
		for _, v := range a.List("forward") {
			s, err := parseAddr(v)
			if err != nil {
				return c.Fail(err)
			}
			fw = append(fw, s)
		}
		e.Set("forward", strs(fw))
		if v := a.Str("via"); v != "" {
			e.Set("via", v)
		}
		if v := a.Str("on-failure"); v != "" {
			e.Set("on_failure", v)
		}
	case a.Str("block") != "":
		e.Set("action", a.Str("block"))
	case a.Str("address") != "":
		s, err := parseAddr(a.Str("address"))
		if err != nil {
			return c.Fail(err)
		}
		e.Set("action", "address")
		e.Set("address", s)
	default:
		return c.Failf("say what to do with the zone: --forward SERVER..., --block nxdomain|refuse or --address IP")
	}
	if only := a.List("only"); len(only) > 0 {
		e.Set("only", strs(only))
	}
	rc := cli.EditWith(c, a, func(cfg *config.Map) (string, error) {
		_, ov, err := overrides(cfg)
		if err != nil {
			return "", err
		}
		upsert(ov, "zones", "zone", zone, e)
		return "zone override " + zone, nil
	}, liveApply)
	return recordExpiry(c, rc, expiry.DNSZone, zone, forD)
}

func runZoneRm(c *cli.Ctx, a *cli.Args) int {
	zone := fq(a.Str("zone"))
	rc := cli.EditWith(c, a, func(cfg *config.Map) (string, error) {
		if err := removeEntry(cfg, "zones", "zone", zone, "zone"); err != nil {
			return "", err
		}
		return "removed zone override " + zone, nil
	}, liveApply)
	return recordExpiry(c, rc, expiry.DNSZone, zone, 0)
}

// ---- list ----

func text(v any) string {
	if v == nil {
		return "None"
	}
	return fmt.Sprint(v)
}

func joinList(v any, sep string) string {
	if l, ok := v.([]any); ok {
		parts := make([]string, len(l))
		for i, e := range l {
			parts[i] = text(e)
		}
		return strings.Join(parts, sep)
	}
	return text(v)
}

func get(m any, k string) any {
	d, ok := m.(*config.Map)
	if !ok {
		return nil
	}
	v, _ := d.Get(k)
	return v
}

func seenBy(e any) string {
	if l, ok := get(e, "only").([]any); ok && len(l) > 0 {
		return joinList(l, ",")
	}
	return "all"
}

func runOverrideList(c *cli.Ctx, a *cli.Args) int {
	cfg, err := cli.LoadConfig(c.ConfigPath(a))
	if err != nil {
		return c.Fail(err)
	}
	ov := get(get(cfg, "dns"), "overrides")
	st := expiry.Store{Path: c.RP(paths.ExpiryFile)}
	pending, _ := st.List()
	exp := func(kind, name string) string {
		for _, e := range pending {
			if e.Kind == kind && e.Target == name {
				return strings.SplitN(expiry.Left(e, c.Now()), " (", 2)[0]
			}
		}
		return ""
	}
	rows := [][]string{{"KIND", "NAME", "ANSWER", "SEEN BY"}}
	if len(pending) > 0 { // R-CLI-38: the column only exists while something is pending, so the list is unchanged otherwise
		rows[0] = append(rows[0], "EXPIRES")
	}
	hosts, _ := get(ov, "hosts").([]any)
	for _, h := range hosts {
		row := []string{"host", text(get(h, "name")), joinList(get(h, "address"), ", "), seenBy(h)}
		if len(pending) > 0 {
			row = append(row, exp(expiry.DNSHost, fq(text(get(h, "name")))))
		}
		rows = append(rows, row)
	}
	zones, _ := get(ov, "zones").([]any)
	for _, z := range zones {
		var what string
		if fw := get(z, "forward"); fw != nil {
			what = "forward " + joinList(fw, ", ")
			if v := get(z, "via"); v != nil && v != "" {
				what += " via " + text(v)
			}
		} else {
			what = text(get(z, "action"))
			if v := get(z, "address"); v != nil && v != "" {
				what += " " + text(v)
			}
		}
		row := []string{"zone", text(get(z, "zone")), what, seenBy(z)}
		if len(pending) > 0 {
			row = append(row, exp(expiry.DNSZone, fq(text(get(z, "zone")))))
		}
		rows = append(rows, row)
	}
	if len(rows) == 1 {
		c.Println("no overrides (dns.overrides in dmzd.yml)")
		return 0
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	return 0
}

// ---- live apply (R-CLI-22) ----

// liveApply renders the dnsdist data file of the new config, writes it, has dnsdist re-read it and puts the old file back when the reload is
// refused. It replaces the full apply of R-CLI-6 step 9.
func liveApply(c *cli.Ctx, path string, next *config.Map) int {
	m, err := model.Resolve(next)
	if err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	f := render.Render(m).File(dataPlanPath)
	if f == nil {
		c.Println("no LAN zone has DNS on: the override is saved in dmzd.yml, there is no dnsdist table to reload")
		return 0
	}
	old, rerr := os.ReadFile(DataFile)
	if err := atomicWrite(DataFile, f.Content, 0o644); err != nil {
		return c.Failf("cannot write %s: %s (run as root)", DataFile, errText(err))
	}
	out, err := reloadData(c)
	if err != nil {
		if rerr == nil {
			_ = atomicWrite(DataFile, string(old), 0o644)
		}
		return c.Fail(err)
	}
	c.Println(out)
	if m.Ha != nil {
		c.Println("HA: copy dmzd.yml to the other node and run `dmzctl dns reload` there after `dmzctl apply --tags dns` " +
			"(the two nodes do not sync overrides at run time)")
	}
	return 0
}
