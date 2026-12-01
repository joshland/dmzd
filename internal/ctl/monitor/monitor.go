// SPDX-License-Identifier: GPL-2.0-only

// Package monitor is `dmzctl monitor` (R-CLI-19, R-CLI-20): conntrack accounting and timestamps on and off.
package monitor

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/conn"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

const (
	accountingPath = "/proc/sys/net/netfilter/nf_conntrack_acct"
	timestampsPath = "/proc/sys/net/netfilter/nf_conntrack_timestamp"
)

func init() {
	cli.Register(Spec())
}

// Spec is the `monitor` group; without a subcommand it shows the status.
func Spec() *cli.Spec {
	sw := func(name string, on bool, help string) *cli.Spec {
		fl := []*cli.Flag{{Names: []string{"--persist"}, Dest: "persist", Kind: cli.Bool, Help: "also write monitor.detail to gateway.yml and apply"}}
		if on {
			fl = append(fl, &cli.Flag{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Metavar: "DURATION", Help: "switch it off again after this long (30m, 2h, 1d); not with --persist"})
		}
		return &cli.Spec{Name: name, Help: help,
			Flags: append(fl, cli.EditFlags()...),
			Run:   func(c *cli.Ctx, a *cli.Args) int { return Switch(c, a, on) }}
	}
	return &cli.Spec{Name: "monitor", Root: cli.RootYes, Help: "monitor mode: conntrack accounting + timestamps on/off", Run: Status, Subs: []*cli.Spec{
		{Name: "status", Help: "show monitor mode and what it depends on (default)", Run: Status},
		sw("on", true, "enable conntrack accounting and timestamps"),
		sw("off", false, "disable them again (cheaper forwarding)"),
	}}
}

// State is the runtime state of accounting and timestamps; nil = key missing (module not loaded).
type State struct{ Accounting, Timestamps *bool }

// ReadState reads the two sysctls (R-CLI-19).
func ReadState(c *cli.Ctx) State {
	f := func(path string) *bool {
		v, ok := conn.ReadInt(c, path)
		if !ok {
			return nil
		}
		b := v != 0
		return &b
	}
	return State{f(accountingPath), f(timestampsPath)}
}

// SetState writes 1 or 0 to both sysctls (R-CLI-20).
func SetState(c *cli.Ctx, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	for _, p := range []string{accountingPath, timestampsPath} {
		if err := os.WriteFile(c.RP(p), []byte(v), 0o644); err != nil {
			msg := err.Error()
			var pe *fs.PathError
			if errors.As(err, &pe) {
				msg = pe.Err.Error()
			}
			if msg != "" {
				msg = strings.ToUpper(msg[:1]) + msg[1:]
			}
			return cli.Errorf("cannot set %s: %s (need root, and the nf_conntrack module loaded)", p, msg)
		}
	}
	return nil
}

func flag(v *bool) string {
	switch {
	case v == nil:
		return "n/a"
	case *v:
		return "on"
	}
	return "off"
}

// CountRules counts the rows `fw counters` would show (R-CLI-13) that are not in drop_log, from `nft -j list table inet dmz` output.
func CountRules(doc []byte) (int, error) {
	var d struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return 0, err
	}
	n := 0
	for _, item := range d.Nftables {
		if raw, ok := item["rule"]; ok {
			var r struct {
				Chain string                       `json:"chain"`
				Expr  []map[string]json.RawMessage `json:"expr"`
			}
			if json.Unmarshal(raw, &r) != nil {
				continue
			}
			counter := false
			for _, e := range r.Expr {
				if v, ok := e["counter"]; ok && string(v) != "null" {
					counter = true // the last counter wins in the formula; one is enough to make a row
				}
			}
			if counter && r.Chain != "drop_log" {
				n++
			}
		} else if _, ok := item["counter"]; ok { // a named counter: chain "-"
			n++
		}
	}
	return n, nil
}

func ruleCounters(c *cli.Ctx) (int, bool) {
	r, err := conn.RunTool(c, 0, "nft", "-j", "list", "table", "inet", "dmz")
	if err != nil || r.Code != 0 {
		return 0, false
	}
	n, err := CountRules([]byte(r.Stdout))
	return n, err == nil
}

func flowtableLoaded(c *cli.Ctx) bool {
	r, err := conn.RunTool(c, 0, "nft", "list", "flowtables")
	return err == nil && r.Code == 0 && strings.Contains(r.Stdout, "flowtable ft")
}

// Status is `dmzctl monitor [status]` (R-CLI-19).
func Status(c *cli.Ctx, a *cli.Args) int {
	st := ReadState(c)
	var runtime *bool
	if st.Accounting != nil && st.Timestamps != nil {
		v := *st.Accounting && *st.Timestamps
		runtime = &v
	}
	m, err := status.LoadModel(c.ConfigPath(a))
	if err != nil {
		m = nil
	}
	c.Println("monitor mode   " + flag(runtime))
	if e, ok := (&expiry.Store{Path: c.RP(paths.ExpiryFile)}).Find(expiry.Monitor, "monitor"); ok {
		c.Println("  " + expiry.Left(e, c.Now()) + ": then it reverts to the configured value")
	}
	c.Println("  conntrack accounting   " + flag(st.Accounting))
	c.Println("  conntrack timestamps   " + flag(st.Timestamps))
	if m != nil {
		line := "  gateway.yml monitor.detail   false"
		if m.MonitorDetail {
			line = "  gateway.yml monitor.detail   true"
		}
		if runtime != nil && *runtime != m.MonitorDetail {
			line += "   <-- differs from the running state (reboot/apply will reset it)"
		}
		c.Println(line)
	}
	line := "  rule counters          n/a (need root?)"
	if n, ok := ruleCounters(c); ok {
		line = "  rule counters          " + strconv.Itoa(n) + " rule(s)"
	}
	if m != nil && !m.Performance.RuleCounters {
		line += "   (performance.rule_counters: false)"
	}
	c.Println(line)
	if flowtableLoaded(c) {
		c.Println("  flowtable              active: offloaded flows skip conntrack accounting and rule counters after their first packets")
	}
	if count, mx, ok := conn.Usage(c); ok {
		c.Println("  conntrack table        " + conn.UsageText(count, mx))
	}
	return 0
}

// Switch is `dmzctl monitor on|off` (R-CLI-20).
func Switch(c *cli.Ctx, a *cli.Args, on bool) int {
	persist := a.Bool("persist")
	var forD time.Duration
	if on && a.Str("for") != "" { // R-CLI-38: parse before changing anything
		if persist {
			return c.Failf("--for and --persist do not go together: a persisted switch has no expiry")
		}
		d, err := expiry.ParseFor(a.Str("for"))
		if err != nil {
			return c.Fail(err)
		}
		forD = d
	}
	if err := SetState(c, on); err != nil {
		return c.Fail(err)
	}
	st := expiry.Store{Path: c.RP(paths.ExpiryFile)}
	if forD > 0 {
		e, err := st.Set(expiry.Monitor, "monitor", c.Now(), forD)
		if err != nil {
			return c.Failf("monitor mode is on, but its expiry could not be recorded: %v", err)
		}
		c.Println("monitor mode reverts to the configured value: " + expiry.Left(e, c.Now()))
	} else if _, err := st.Cancel(expiry.Monitor, "monitor"); err != nil { // any other change of the switch ends an earlier expiry
		c.Println("warning: could not clear the earlier expiry: " + err.Error())
	}
	word, verb := "off", "disabled"
	if on {
		word, verb = "on", "enabled"
	}
	tail := "; reset to the configured value on reboot or apply)"
	if persist {
		tail = ")"
	}
	c.Printf("monitor mode %s: conntrack accounting and timestamps %s (runtime%s\n", word, verb, tail)
	if on {
		if m, err := status.LoadModel(c.ConfigPath(a)); err == nil && m.Performance.Flowtable {
			c.Println("note: performance.flowtable is enabled, so established flows are offloaded and will show little or no byte/packet accounting")
		}
		c.Println("try: dmzctl conn top | dmzctl conn list | dmzctl conn watch | dmzctl fw counters")
	}
	if !persist {
		return 0
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		return mutate(cfg, on), nil
	})
}

// mutate sets monitor.detail (on) or removes it and an emptied monitor: key (off) (R-CLI-20). Map has no delete, so the document is rebuilt in place.
func mutate(cfg *config.Map, on bool) string {
	if on {
		mon, ok := cfg.Get("monitor")
		mm, isMap := mon.(*config.Map)
		if !ok || !isMap || mm == nil {
			mm = config.NewMap()
			cfg.Set("monitor", mm)
		}
		mm.Set("detail", true)
		return "monitor.detail enabled"
	}
	rebuild := func(src *config.Map, skip string) *config.Map {
		n := config.NewMap()
		for _, k := range src.Keys() {
			if k == skip {
				continue
			}
			v, _ := src.Get(k)
			n.Set(k, v)
		}
		return n
	}
	if v, ok := cfg.Get("monitor"); ok {
		if mm, isMap := v.(*config.Map); isMap {
			mon := rebuild(mm, "detail")
			if mon.Len() == 0 {
				*cfg = *rebuild(cfg, "monitor")
			} else {
				cfg.Set("monitor", mon)
			}
		}
	}
	return "monitor.detail disabled"
}
