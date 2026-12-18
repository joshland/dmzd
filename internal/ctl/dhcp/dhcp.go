// SPDX-License-Identifier: GPL-2.0-only

package dhcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/kea"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(Spec()) }

// Spec is the `dmzctl dhcp` command group (R-CLI-23).
func Spec() *cli.Spec {
	return &cli.Spec{Name: "dhcp", Root: cli.RootYes, Help: "Kea DHCP: status, leases, history, release, reserve", Subs: []*cli.Spec{
		{Name: "status", Help: "service, pool use, packet counters, HA state", Run: runStatus},
		{Name: "leases", Help: "current leases", Flags: []*cli.Flag{
			{Names: []string{"--active"}, Dest: "active", Kind: cli.Bool},
			{Names: []string{"--expired"}, Dest: "expired", Kind: cli.Bool},
			{Names: []string{"--mac"}, Dest: "mac", Kind: cli.String},
			{Names: []string{"--ip"}, Dest: "ip", Kind: cli.String},
			{Names: []string{"--host"}, Dest: "host", Kind: cli.String, Help: "hostname substring"},
		}, Run: runLeases},
		{Name: "history", Help: "lease events from the Kea log", Flags: []*cli.Flag{
			{Names: []string{"--mac"}, Dest: "mac", Kind: cli.String},
			{Names: []string{"--since"}, Dest: "since", Kind: cli.String, Default: "1d"},
			{Names: []string{"-n"}, Dest: "n", Kind: cli.Int, Default: "50"},
		}, Run: runHistory},
		{Name: "release", Help: "delete a lease", Args: []*cli.Arg{{Name: "ip", N: cli.One}}, Run: runRelease},
		{Name: "reserve", Help: "add a static reservation (edits dmzd.yml, then applies)",
			Flags: append([]*cli.Flag{
				{Names: []string{"--host"}, Dest: "host", Kind: cli.String, Required: true},
				{Names: []string{"--mac"}, Dest: "mac", Kind: cli.String, Required: true},
				{Names: []string{"--ip"}, Dest: "ip", Kind: cli.String, Required: true},
				{Names: []string{"--zone"}, Dest: "zone", Kind: cli.String, Help: "the LAN zone, when lan: lists several (R-CLI-106)"},
			}, cli.EditFlags()...), Run: runReserve},
	}}
}

func client(c *cli.Ctx) *kea.Client { return &kea.Client{Path: c.RP(paths.KeaSocket), Dial: kea.Dial} }

// ---- status ----

// loadModel is the validated model of the configured dmzd.yml (the formula's common.model).
func loadModel(c *cli.Ctx, a *cli.Args) (*model.Model, error) {
	path := c.ConfigPath(a)
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	if errs := validate.Validate(cfg); len(errs) > 0 {
		return nil, cli.Errorf("%s is invalid:\n  - %s", path, strings.Join(errs, "\n  - "))
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		return nil, cli.Errorf("%v", err)
	}
	return m, nil
}

// object decodes a JSON object keeping its key order and numbers as written.
func object(raw json.RawMessage) (keys []string, vals map[string]any) {
	vals = map[string]any{}
	if raw == nil {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			return
		}
		k := kt.(string)
		if _, dup := vals[k]; !dup {
			keys = append(keys, k)
		}
		vals[k] = v
	}
	return
}

func num(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

// stat is the first value of a statistic: [[value, timestamp], ...].
func stat(stats map[string]any, name string) (any, bool) {
	l, ok := stats[name].([]any)
	if !ok || len(l) == 0 {
		return nil, false
	}
	in, ok := l[0].([]any)
	if !ok || len(in) == 0 {
		return nil, false
	}
	return in[0], true
}

func get(m any, k string) any {
	d, _ := m.(map[string]any)
	return d[k]
}

func orQ(v any) string {
	if v == nil {
		return "?"
	}
	return kea.PyStr(v)
}

func age(v any) string {
	f, _ := num(v)
	return cli.HumanAge(int64(f))
}

func runStatus(c *cli.Ctx, a *cli.Args) int {
	var rng *model.IPRange
	if m, err := loadModel(c, a); err == nil {
		served := m.DhcpLans()
		if len(served) == 0 {
			c.Println("DHCP is disabled in dmzd.yml (lan.dhcp.enabled: false)")
			return 0
		}
		rng = served[0].Dhcp.Range
	}
	k := client(c)
	r, err := k.Command("status-get", nil)
	if err != nil {
		return c.Fail(err)
	}
	_, st := object(r.Args)
	uptime, reload := age(st["uptime"]), age(st["reload"])
	c.Printf("kea-dhcp4   pid %s, up %s, last reload %s ago\n", orQ(st["pid"]), uptime, reload)
	if ha, ok := st["high-availability"].([]any); ok && len(ha) > 0 {
		srv := get(ha[0], "ha-servers")
		loc, rem := get(srv, "local"), get(srv, "remote")
		c.Printf("HA          %s state=%s; peer %s state=%s in-touch=%s\n", orQ(get(loc, "role")), orQ(get(loc, "state")),
			orQ(get(rem, "server-name")), orQ(get(rem, "last-state")), orQ(get(rem, "in-touch")))
	}
	r, err = k.Command("statistic-get-all", nil)
	if err != nil {
		return c.Fail(err)
	}
	keys, stats := object(r.Args)
	var tot, asg any
	var haveTot, haveAsg bool
	for _, key := range keys {
		if strings.HasSuffix(key, ".total-addresses") && !haveTot {
			tot, _ = stat(stats, key)
			haveTot = tot != nil
		}
		if strings.HasSuffix(key, ".assigned-addresses") && !haveAsg {
			asg, _ = stat(stats, key)
			haveAsg = asg != nil
		}
	}
	if tf, _ := num(tot); tot != nil && tf != 0 {
		af, _ := num(asg)
		line := fmt.Sprintf("pool        %s/%s addresses assigned (%.0f%%)", kea.PyStr(asg), kea.PyStr(tot), 100*af/tf)
		if rng != nil {
			line += fmt.Sprintf("  range %s - %s", rng.Lo, rng.Hi)
		}
		c.Println(line)
	}
	for _, p := range [][2]string{{"discover", "pkt4-discover-received"}, {"request", "pkt4-request-received"}, {"ack sent", "pkt4-ack-sent"},
		{"nak sent", "pkt4-nak-sent"}, {"offer sent", "pkt4-offer-sent"}, {"declines", "pkt4-decline-received"}} {
		if v, ok := stat(stats, p[1]); ok && v != nil {
			c.Printf("%-11s %s\n", p[0], kea.PyStr(v))
		}
	}
	nak, _ := stat(stats, "pkt4-nak-sent")
	ack, ackOK := stat(stats, "pkt4-ack-sent")
	nf, _ := num(nak)
	af, _ := num(ack)
	if nak != nil && nf != 0 && ackOK && ack != nil && nf > af/2 {
		c.Println("warning     many NAKs: clients may be asking for addresses outside the pool")
	}
	return 0
}

// ---- leases ---

func parseIP(v string) (string, error) {
	a, err := validate.ParseIP4(v)
	if err != nil {
		return "", cli.Errorf("bad IPv4 address '%s'", v)
	}
	return a.String(), nil
}

func runLeases(c *cli.Ctx, a *cli.Args) int {
	if a.Bool("active") && a.Bool("expired") {
		fmt.Fprintf(c.Stderr, "%s: error: argument --expired: not allowed with argument --active\n", strings.Join(a.Path, " "))
		return 2
	}
	if ip := a.Str("ip"); ip != "" {
		if _, err := parseIP(ip); err != nil {
			return c.Fail(err)
		}
	}
	leases, err := client(c).Leases()
	if err != nil {
		return c.Fail(err)
	}
	now := float64(c.Now().UnixNano()) / 1e9
	f := kea.Filter{IP: a.Str("ip"), Host: a.Str("host"), Active: a.Bool("active"), Expired: a.Bool("expired")}
	if m := a.Str("mac"); m != "" {
		if f.MAC, err = validate.NormMAC(m); err != nil {
			return c.Fail(cli.Errorf("%v", err))
		}
	}
	sel := kea.FilterLeases(leases, f, now)
	rows := [][]string{{"IP", "MAC", "HOSTNAME", "STATE", "EXPIRES"}}
	for _, l := range sel {
		host := l.Hostname
		if host == "" {
			host = "-"
		}
		left := float64(l.Expiry()) - now
		exp := "ago " + cli.HumanAge(int64(-left))
		if left > 0 {
			exp = "in " + cli.HumanAge(int64(left))
		}
		rows = append(rows, []string{l.IP, l.MAC, host, l.Status(now), exp})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	c.Printf("\n%d lease(s)\n", len(sel))
	return 0
}

// ---- history ---

// Event is one lease event of the Kea journal (R-CLI-11).
type Event struct{ TS, Event, IP, MAC string }

var (
	isoRE = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})`)
	macRE = regexp.MustCompile(`\[hwtype=\d+ ([0-9a-fA-F:]+)\]`)
	evRE  = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"ALLOC", regexp.MustCompile(`DHCP4_LEASE_ALLOC.*?lease (\d+\.\d+\.\d+\.\d+) has been allocated`)},
		{"REUSE", regexp.MustCompile(`DHCP4_LEASE_REUSE.*?lease (\d+\.\d+\.\d+\.\d+)`)},
		{"OFFER", regexp.MustCompile(`DHCP4_LEASE_ADVERT.*?lease (\d+\.\d+\.\d+\.\d+) will be advertised`)},
		{"RELEASE", regexp.MustCompile(`DHCP4_RELEASE\b.*?address (\d+\.\d+\.\d+\.\d+) was released`)},
		{"DECLINE", regexp.MustCompile(`DHCP4_DECLINE_LEASE.*?[Aa]ddr(?:ess)? (\d+\.\d+\.\d+\.\d+)`)},
	}
)

// ParseHistory reads a Kea journal line (R-CLI-11); the first matching pattern wins.
func ParseHistory(line string) (Event, bool) {
	for _, e := range evRE {
		m := e.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ev := Event{Event: e.name, IP: m[1]}
		if t := isoRE.FindStringSubmatch(line); t != nil {
			ev.TS = t[1] + " " + t[2]
		}
		if mm := macRE.FindStringSubmatch(line); mm != nil {
			ev.MAC = strings.ToLower(mm[1])
		}
		return ev, true
	}
	return Event{}, false
}

// journal is `journalctl --no-pager -o cat <args>` as lines (R-CLI-5); a failing journalctl is not an error, a missing one is.
func journal(c *cli.Ctx, timeout int, args ...string) ([]string, error) {
	argv := append([]string{"journalctl", "--no-pager", "-o", "cat"}, args...)
	r := c.ExecRaw(secs(timeout), apply.Cmd{Argv: argv})
	if r.Err != nil {
		if _, isExit := r.Err.(*cli.ExitError); !isExit {
			return nil, r.Err
		}
	}
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(r.Stdout, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

func runHistory(c *cli.Ctx, a *cli.Args) int {
	var mac string
	if m := a.Str("mac"); m != "" {
		var err error
		if mac, err = validate.NormMAC(m); err != nil {
			return c.Fail(cli.Errorf("%v", err))
		}
	}
	since := a.Str("since")
	n, err := cli.ParseSince(since)
	if err != nil {
		return c.Fail(err)
	}
	keaUnit := "kea-dhcp4"
	if f := distro.FromRoot(c.RP); f != nil {
		keaUnit = f.Unit(keaUnit) // R-APPLY-3: kea-dhcp4-server on Debian
	}
	lines, err := journal(c, 60, "-u", keaUnit, "--since", cli.JournalSince(n), "-o", "short-iso")
	if err != nil {
		return c.Fail(err)
	}
	var ev []Event
	for _, l := range lines {
		if e, ok := ParseHistory(l); ok && (mac == "" || e.MAC == mac) {
			ev = append(ev, e)
		}
	}
	shown := ev
	if k := a.Int("n"); k != 0 && k < len(ev) { // Python: ev[-n:]
		shown = ev[len(ev)-k:]
	}
	rows := [][]string{{"TIME", "EVENT", "IP", "MAC"}}
	for _, e := range shown {
		rows = append(rows, []string{e.TS, e.Event, e.IP, e.MAC})
	}
	fmt.Fprint(c.Stdout, cli.Table(rows))
	c.Printf("\n%d event(s) in the last %s  (ALLOC = grant or renewal, OFFER = answer to a discover)\n", len(ev), since)
	return 0
}

// ---- release, reserve ---

func runRelease(c *cli.Ctx, a *cli.Args) int {
	ip, err := parseIP(a.Str("ip"))
	if err != nil {
		return c.Fail(err)
	}
	r, err := client(c).Command("lease4-del", map[string]any{"ip-address": ip})
	if err != nil {
		return c.Fail(err)
	}
	if r.Empty {
		return c.Failf("no lease for %s", ip)
	}
	c.Printf("released %s\n", ip)
	return 0
}

func pyGet(m *config.Map, k string) string {
	v, ok := m.Get(k)
	if !ok || v == nil {
		return "None"
	}
	return fmt.Sprint(v)
}

func runReserve(c *cli.Ctx, a *cli.Args) int {
	mac, err := validate.NormMAC(a.Str("mac"))
	if err != nil {
		return c.Failf("--mac: %v", err)
	}
	ip, err := parseIP(a.Str("ip"))
	if err != nil {
		return c.Fail(err)
	}
	host := strings.ToLower(a.Str("host"))
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		lan, err := ctlnet.LanZone(cfg, a.Str("zone"), true) // R-CLI-106: a mapping, a list of one, or the zone --zone names
		if err != nil {
			return "", err
		}
		dhcp, err := section(lan, "dhcp")
		if err != nil {
			return "", err
		}
		var res []any
		if v, ok := dhcp.Get("reservations"); ok && v != nil {
			if res, ok = v.([]any); !ok {
				return "", cli.Errorf("lan.dhcp.reservations must be a list")
			}
		}
		for _, e := range res {
			r, ok := e.(*config.Map)
			if !ok {
				continue
			}
			if m, _ := r.Get("mac"); strings.ToLower(fmt.Sprint(orEmpty(m))) == mac {
				return "", cli.Errorf("MAC %s already reserved (%s %s)", mac, pyGet(r, "hostname"), pyGet(r, "ip"))
			}
			if pyGet(r, "ip") == ip {
				who := pyGet(r, "hostname")
				if h, _ := r.Get("hostname"); h == nil || h == "" {
					who = pyGet(r, "mac")
				}
				return "", cli.Errorf("IP %s already reserved for %s", ip, who)
			}
			if h, _ := r.Get("hostname"); h == host {
				return "", cli.Errorf("hostname '%s' already reserved (%s)", host, pyGet(r, "ip"))
			}
		}
		e := config.NewMap()
		e.Set("hostname", host)
		e.Set("mac", mac)
		e.Set("ip", ip)
		dhcp.Set("reservations", append(res, e))
		return fmt.Sprintf("reserved %s for %s (%s)", ip, host, mac), nil
	})
}

func orEmpty(v any) any {
	if v == nil {
		return ""
	}
	return v
}

// section is cfg[key] as a mapping, created when absent (Python setdefault).
func section(m *config.Map, key string) (*config.Map, error) {
	v, ok := m.Get(key)
	if !ok {
		n := config.NewMap()
		m.Set(key, n)
		return n, nil
	}
	if d, ok := v.(*config.Map); ok {
		return d, nil
	}
	return nil, cli.Errorf("%s: this command works on the mapping form of `%s:` only", key, key)
}

func secs(n int) time.Duration { return time.Duration(n) * time.Second }
