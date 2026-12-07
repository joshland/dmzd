// SPDX-License-Identifier: GPL-2.0-only

// Package ddns is `dmzctl ddns update | status`: dynamic DNS names kept at the WAN's IPv4 address (Q-DNS-11, R-DNS-27). The provider credentials are
// read from each entry's secret_file (mode 0600) and are never printed, logged or stored.
package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func init() { cli.Register(Spec()) }

// Spec is the `ddns` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "ddns", Root: cli.RootYes, Help: "dynamic DNS: names kept at the WAN address",
		Desc: "dmzctl ddns status | update: the `ddns:` names of dmzd.yml (see docs/admin/DDNS.md for the providers), kept at the WAN's IPv4 address.\n\n" +
			"  dmzctl ddns status                 each name: what DNS answers, the last update and its result\n" +
			"  dmzctl ddns update                 set every name to the WAN address now\n" +
			"  dmzctl ddns update --if-changed    only names whose last good update had another address (the timer's mode, every 5 minutes)\n" +
			"  dmzctl ddns add NAME --provider P [--secret-file F] [--zone Z] [--ttl S] [--option KEY=VALUE]   add a name (edits dmzd.yml)\n" +
			"  dmzctl ddns remove NAME            take a name out (its DNS record is left as it is)\n" +
			"  dmzctl ddns disable | enable       turn dynamic DNS off (names kept, nothing sent) or on again\n\n" +
			"The credentials: dmzctl secret set /etc/dmz/ddns/route53.secret, then paste ACCESS_KEY_ID:SECRET_ACCESS_KEY;\n" +
			"for Cloudflare: dmzctl secret set /etc/dmz/ddns/cloudflare.secret, then paste the API token.\n" +
			"On an HA pair only the active node (MASTER) updates.\n",
		Subs: []*cli.Spec{
			{Name: "status", Help: "each name, the address DNS gives, the last update", Run: runStatus},
			addSpec(), removeSpec(), switchSpec("enable", true), switchSpec("disable", false),
			{Name: "update", Help: "set the names to the WAN address",
				Flags: []*cli.Flag{
					{Names: []string{"--if-changed"}, Dest: "if-changed", Kind: cli.Bool, Help: "only names whose address changed since their last good update"},
					{Names: []string{"--name"}, Dest: "name", Kind: cli.String, Help: "only this name"},
				},
				Run: runUpdate},
		},
	}
}

// Route53 and Cloudflare are the clients; tests replace them.
var (
	Route53    = func() *dd.Route53 { return dd.NewRoute53() }
	Cloudflare = func() *dd.Cloudflare { return dd.NewCloudflare() }
)

// Lookup resolves a name's IPv4 addresses for status; tests replace it.
var Lookup = func(name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return lookupIPv4(ctx, name)
}

// Entry is the last update of one name in the state file.
type Entry = dd.Entry

func statePath(c *cli.Ctx) string { return c.RP(dd.StateFile) }

func readState(c *cli.Ctx) map[string]Entry {
	b, _ := os.ReadFile(statePath(c))
	return dd.ParseState(b)
}

func writeState(c *cli.Ctx, st map[string]Entry) error {
	p := statePath(c)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return cli.Errorf("cannot write %s: %s", p, ctlnet.Errno(err))
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		return cli.Errorf("cannot write %s: %s", p, ctlnet.Errno(err))
	}
	return nil
}

// readSecret is the whole secret file, opened without following a symlink, refused when another user than root (or the caller) owns it, when group or
// others have any access, or when it is empty (as the HE update's password file, R-HE-6 step 5).
func readSecret(c *cli.Ctx, path string) (string, error) {
	f, err := os.OpenFile(c.RP(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", cli.Errorf("secret_file %s: %s (set it with: dmzctl secret set %s)", path, ctlnet.Errno(err), path)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", cli.Errorf("secret_file %s: %s", path, ctlnet.Errno(err))
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if uid := int(sys.Uid); uid != 0 && uid != os.Geteuid() {
			return "", cli.Errorf("secret_file %s: owned by uid %d; it must belong to root", path, uid)
		}
	}
	if mode := st.Mode().Perm(); mode&0o077 != 0 {
		return "", cli.Errorf("secret_file %s: mode %04o; it must be 0600 (nobody else may read it)", path, uint32(mode))
	}
	b, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	if strings.TrimSpace(string(b)) == "" {
		return "", cli.Errorf("secret_file %s is empty", path)
	}
	return string(b), nil
}

// Update sets each entry (only name, when given) to the public WAN address (R-DNS-27); the exit code is 1 when any entry failed.
func Update(c *cli.Ctx, m *model.Model, ifChanged bool, only string) int {
	if len(m.DDNS) == 0 {
		c.Println("no ddns names in dmzd.yml: nothing to do")
		return 0
	}
	if m.DDNSOff {
		c.Println("dynamic DNS is off in dmzd.yml (ddns.enabled: false): nothing sent; dmzctl ddns enable turns it on")
		return 0
	}
	if m.Ha != nil { // a standby would point the names at itself, or at nothing (Q-DNS-11: the active node updates)
		if st := ctlnet.ReadHAState(c); st != "MASTER" {
			if st == "" {
				st = "unknown"
			}
			c.Printf("this node is not the HA master (state %s); the names are updated by the master only\n", st)
			return 0
		}
	}
	ip := ctlnet.PublicIPv4(c, m)
	if ip == "" {
		fmt.Fprintf(c.Stderr, "the WAN %s has no IPv4 address yet\n", m.Wan.Name)
		return 1
	}
	st := readState(c)
	rc, found := 0, false
	for _, e := range m.DDNS {
		if only != "" && e.Name != strings.ToLower(strings.TrimSuffix(only, ".")) {
			continue
		}
		found = true
		last, had := st[e.Name]
		if ifChanged && had && last.OK && last.IP == ip && (last.Conf == "" || last.Conf == conf(e)) {
			c.Printf("%s: unchanged (%s)\n", e.Name, ip)
			continue
		}
		res, zone, err := update(c, e, ip, last)
		ent := Entry{IP: ip, When: c.Now().Unix(), OK: err == nil, Zone: zone, Conf: conf(e)}
		if err != nil {
			ent.Result = trunc(cli.Safe(err.Error()), 200)
			fmt.Fprintf(c.Stderr, "%s: not updated to %s: %s\n", e.Name, ip, ent.Result)
			rc = 1
		} else {
			ent.Result = res
			c.Printf("%s: %s (%s)\n", e.Name, ip, res)
		}
		st[e.Name] = ent
	}
	if only != "" && !found {
		fmt.Fprintf(c.Stderr, "%s is not a ddns name of dmzd.yml\n", only)
		return 1
	}
	if err := writeState(c, st); err != nil {
		fmt.Fprintln(c.Stderr, err)
		return 1
	}
	return rc
}

// conf is the settings an update is sent with (Q-DNS-13): a name whose zone, TTL, provider or secret file changed is sent again by --if-changed.
func conf(e model.DDNS) string {
	c := fmt.Sprintf("%s %s %d %s", e.Provider, e.Zone, e.TTL, e.SecretFile)
	if len(e.Options) > 0 { // R-DNS-32: an entry without options keeps the conf it always had
		ks := make([]string, 0, len(e.Options))
		for k := range e.Options {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			c += " " + k + "=" + e.Options[k]
		}
	}
	return c
}

// update is one entry with its provider; the zone is returned so that a looked-up zone is kept in the state.
func update(c *cli.Ctx, e model.DDNS, ip string, last Entry) (string, string, error) {
	raw, err := readSecret(c, e.SecretFile)
	if err != nil {
		return "", "", err
	}
	switch e.Provider {
	case "route53":
		cr, err := dd.ParseAWSCreds(raw)
		if err != nil {
			return "", "", fmt.Errorf("secret_file %s: %v", e.SecretFile, err)
		}
		r := Route53()
		ctx := context.Background()
		zone := e.Zone
		if zone == "" {
			zone = last.Zone
		}
		if zone == "" {
			if zone, err = r.FindZone(ctx, cr, e.Name); err != nil {
				return "", "", err
			}
		}
		res, err := r.Upsert(ctx, cr, zone, e.Name, ip, e.TTL)
		if e.Zone != "" {
			zone = "" // configured: not kept in the state
		}
		return res, zone, err
	case "cloudflare":
		tok, err := dd.ParseToken(raw)
		if err != nil {
			return "", "", fmt.Errorf("secret_file %s: %v", e.SecretFile, err)
		}
		c := Cloudflare()
		ctx := context.Background()
		zone := e.Zone
		if zone == "" {
			zone = last.Zone
		}
		if zone == "" {
			if zone, err = c.FindZone(ctx, tok, e.Name); err != nil {
				return "", "", err
			}
		}
		res, err := c.Upsert(ctx, tok, zone, e.Name, ip, e.TTL)
		if e.Zone != "" {
			zone = ""
		}
		return res, zone, err
	}
	cl, err := dd.NewClient(e.Provider) // R-DNS-32: every other provider is on the common interface
	if err != nil {
		return "", "", err
	}
	res, err := cl.Update(context.Background(), dd.Request{Name: e.Name, IP: ip, TTL: e.TTL, Zone: e.Zone, Secret: raw, Opt: e.Options})
	if err != nil {
		msg := err.Error()
		if sec := firstSecretLine(raw); len(sec) >= 8 {
			msg = strings.ReplaceAll(msg, sec, "(secret)") // never the secret, whatever a provider echoes
		}
		return "", "", errors.New(msg)
	}
	return res, "", nil
}

func trunc(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func runUpdate(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	return Update(c, m, a.Bool("if-changed"), a.Str("name"))
}

func runStatus(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if len(m.DDNS) == 0 {
		c.Println("no ddns names in dmzd.yml")
		return 0
	}
	if m.DDNSOff {
		c.Println("dynamic DNS: off (ddns.enabled: false): these names are kept in dmzd.yml but not updated; dmzctl ddns enable turns it on")
	} else {
		timer := "unknown"
		if r := c.ExecRaw(5*time.Second, apply.Cmd{Argv: []string{"systemctl", "is-active", "dmz-ddns-update.timer"}}); strings.TrimSpace(r.Stdout) != "" {
			timer = strings.TrimSpace(r.Stdout)
		}
		c.Printf("dynamic DNS: on (dmz-ddns-update.timer %s; every 5 minutes, at once after an apply and when the WAN address changes)\n", timer)
	}
	ip := ctlnet.PublicIPv4(c, m)
	if ip == "" {
		ip = "none yet"
	}
	c.Printf("WAN address: %s", ip)
	if m.Ha != nil {
		s := ctlnet.ReadHAState(c)
		if s == "" {
			s = "unknown"
		}
		c.Printf(" (HA %s; only the master updates)", s)
	}
	c.Println("")
	st := readState(c)
	names := make([]string, 0, len(m.DDNS))
	byName := map[string]model.DDNS{}
	for _, e := range m.DDNS {
		names = append(names, e.Name)
		byName[e.Name] = e
	}
	sort.Strings(names)
	for _, n := range names {
		e := byName[n]
		dns := "?"
		if ips, err := Lookup(n); err == nil {
			dns = strings.Join(ips, ", ")
		} else {
			dns = "no answer"
		}
		c.Printf("%s (%s, ttl %d)\n  dns      %s\n", n, e.Provider, e.TTL, dns)
		if l, ok := st[n]; ok {
			verdict := "ok"
			if !l.OK {
				verdict = "FAILED"
			}
			c.Printf("  update   %s %s to %s: %s\n", time.Unix(l.When, 0).UTC().Format("2006-01-02 15:04:05Z"), verdict, l.IP, cli.Safe(l.Result))
		} else {
			c.Printf("  update   never (dmz-ddns-update.timer runs every 5 minutes; now: dmzctl ddns update)\n")
		}
	}
	return 0
}

func firstSecretLine(raw string) string {
	for _, l := range strings.Split(raw, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			return t
		}
	}
	return ""
}
