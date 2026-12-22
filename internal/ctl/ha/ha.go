// SPDX-License-Identifier: GPL-2.0-only

// Package ha is `dmzctl ha`: VRRP state, shared addresses, maintenance, failover and the shared-WAN takeback (spec 13.11, R-CLI-26; 10 and 11).
package ha

import (
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ctstat"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/holdflag"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// group is the registered `ha` group; AddSub appends a subcommand that lives in another package (`ha add`, which needs bootstrap, which imports this one).
var group = Spec()

func init() { cli.Register(group) }

// AddSub adds a subcommand to the `ha` group (called from another package's init, which runs after this one's).
func AddSub(s *cli.Spec) { group.Subs = append(group.Subs, s) }

// Sleep waits between two polls of `ha failover`; tests replace it.
var Sleep = time.Sleep

// Spec is the `ha` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "ha", Root: cli.RootYes, Help: "A/B pair: status, failover, maintenance",
		Subs: []*cli.Spec{
			{Name: "status", Help: "role, VRRP state, shared addresses, peer, conntrackd", Run: runStatus},
			{Name: "history", Help: "the role changes of this node since boot, with the inferred cause (--json: the raw lines)",
				Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "print the recorded JSON lines"}}, Run: runHistory},
			{Name: "failover", Help: "demote this node so the peer takes over",
				Flags: []*cli.Flag{{Names: []string{"--wait"}, Dest: "wait", Kind: cli.Int, Default: "10", Help: "seconds to wait for the state change"}}, Run: runFailover},
			{Name: "takeback", Help: "shared WAN port: make the primary the active node now (--reset: arm automatic takeback again)",
				Flags: []*cli.Flag{{Names: []string{"--reset"}, Dest: "reset", Kind: cli.Bool, Help: "clear the takeback counter instead (after the flap limit stopped it)"}}, Run: runTakeback},
			takeoverSpec(),
			{Name: "resync", Help: "run conntrackd's role step now: the standby asks the peer for its flows, the active node sends its own (R-HA-35)", Run: runResync},
			{Name: "rate-reset", Help: "clear the role-change limiter (R-HA-30, every HA node) after it stopped automatic takeback", Run: runRateReset},
			{Name: "maintenance", Help: "demote (on) or restore (off) this node",
				Args: []*cli.Arg{{Name: "mode", N: cli.One, Choices: []string{"on", "off"}}}, Run: runMaintenance},
			pairSpec(),
			sealSpec(),
			holdSpec(),
			convertSpec(),
			syncSpec(),
		},
	}
}

// ---- state

func maintenanceOn(c *cli.Ctx) bool {
	s, ok := ctlnet.ReadTrim(c, paths.HAMaintFile)
	return ok && s != "" && s != "0"
}

type vipRow struct {
	label string
	addr  string // address with prefix
	ip    string
	dev   string // "" when not on this node
}

func vips(m *model.Model) []vipRow {
	var out []vipRow
	if m.Ha == nil {
		return nil
	}
	out = append(out, vipRow{label: "lan", addr: m.Ha.VipLan.String(), ip: m.Ha.VipLan.Addr.String()})
	if m.Ha.VipWan != nil {
		out = append(out, vipRow{label: "wan", addr: m.Ha.VipWan.String(), ip: m.Ha.VipWan.Addr.String()})
	}
	for _, v := range m.Ha.VipSecondary {
		out = append(out, vipRow{label: "secondary", addr: v.String(), ip: v.Addr.String()})
	}
	return out
}

// run runs a tool; a tool that cannot be run at all (not found, timed out) is an error, a non-zero exit is not.
func run(c *cli.Ctx, argv ...string) (cli.Result, error) {
	r := c.ExecRaw(0, apply.Cmd{Argv: argv})
	var ee *cli.ExitError
	if r.Err != nil && !errors.As(r.Err, &ee) {
		return r, r.Err
	}
	return r, nil
}

// localAddresses is {ip: ifname} of every IPv4 address on this host (`ip -j addr`; empty when ip is unusable).
func localAddresses(c *cli.Ctx) (map[string]string, error) {
	r, err := run(c, "ip", "-j", "addr")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	if r.Code != 0 {
		return out, nil
	}
	var links []struct {
		Ifname   string `json:"ifname"`
		AddrInfo []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(r.Stdout), &links) != nil {
		return out, nil
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Family == "inet" && a.Local != "" {
				out[a.Local] = l.Ifname
			}
		}
	}
	return out, nil
}

func unitActive(c *cli.Ctx, name string) (string, error) {
	r, err := run(c, "systemctl", "is-active", name)
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(r.Stdout); s != "" {
		return s, nil
	}
	return "unknown", nil
}

// conntrackdLines are the interesting lines of `conntrackd -s`, or nil when it is not available.
func conntrackdLines(c *cli.Ctx) ([]string, bool) {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"conntrackd", "-C", paths.ConntrackdConf, "-s"}})
	if r.Err != nil {
		return nil, false
	}
	keep := []string{"current active connections", "connections created", "connections destroyed", "failed", "cache internal", "cache external"}
	out := []string{}
	for _, l := range strings.Split(r.Stdout, "\n") {
		for _, k := range keep {
			if strings.Contains(l, k) {
				out = append(out, strings.TrimSpace(l))
				break
			}
		}
	}
	return out, true
}

func runStatus(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if m.Ha == nil {
		c.Println("HA is not configured on this node (node.yml has no enabled ha: block)")
		return 0
	}
	if err := status(c, m); err != nil {
		return c.Fail(err)
	}
	return 0
}

// Status prints what `dmzctl ha status` prints for a loaded model (used by `dmzctl bootstrap` to verify a pair).
func Status(c *cli.Ctx, m *model.Model) error { return status(c, m) }

func status(c *cli.Ctx, m *model.Model) error {
	hooverlay.Attach(m, c.RP) // the pin decides "paired" (R-SW-43)
	addrs, err := localAddresses(c)
	if err != nil {
		return err
	}
	rows := vips(m)
	all := len(rows) > 0
	for i := range rows {
		rows[i].dev = addrs[rows[i].ip]
		all = all && rows[i].dev != ""
	}
	state, inferred := ctlnet.ReadHAState(c), false
	if state == "" {
		inferred = true
		state = "BACKUP"
		if all {
			state = "MASTER"
		}
	}
	note := ""
	if inferred {
		note = " (inferred from addresses: no state file yet)"
	}
	c.Printf("role         %s\n", m.Ha.Role)
	c.Printf("state        %s%s\n", state, note)
	printSince(c)                                              // R-HA-51: since when, and how long the last takeover took
	if st, _ := holdflag.Read(c.RP(paths.HAHeldFile)); st.On { // R-HA-59: the persistent hold, before maintenance
		c.Println(HoldLine(st, c.Now()))
	}
	if maintenanceOn(c) {
		c.Println("maintenance  ON (this node is demoted; `dmzctl ha maintenance off` to clear)")
	} else {
		c.Println("maintenance  off")
	}
	elUnit, elLabel := "keepalived", "keepalived"
	if m.SplitLive() { // R-SPLIT-11, R-SPLIT-8: the guard elects in split-ha
		elUnit, elLabel = "dmz-ha-guard", "elector"
	}
	ka, err := unitActive(c, elUnit)
	if err != nil {
		return err
	}
	c.Printf("%-12s %s\n", elLabel, ka)
	pr, err := run(c, "ping", "-c1", "-W1", m.Ha.Peer.String())
	if err != nil {
		return err
	}
	reach := "reachable"
	if pr.Code != 0 {
		reach = "NOT reachable"
	}
	c.Printf("peer         %s %s on %s\n", m.Ha.Peer, reach, m.Ha.Link.Name)
	if o := m.Ha.Overlay; o != nil && !o.Active() { // R-HA-27, R-SW-43, Q-HA-28: until the pin the native ports and the HA address carry them
		c.Println("pairing      not paired: Kea HA and state sync are on the HA address")
	}
	if g := ReadGuard(c); g != nil {
		if g.Clock != nil { // R-HA-34
			printClock(c, g.Clock)
		}
		if g.Witness != nil { // contract ha-lease 9.4: witness, lease and whether failover is allowed
			for _, l := range g.Witness.Lines() {
				c.Println(l)
			}
		}
	}
	if m.Ha.IsSplit() {
		splitStatus(c, m, addrs) // R-SPLIT-8
	}
	c.Println("shared addresses")
	for _, v := range rows {
		where := "not on this node"
		if v.dev != "" {
			where = "held here on " + v.dev
		}
		c.Printf("  %-10s %-20s %s\n", v.label, v.addr, where)
	}
	var ct *ctStats
	if r := c.ExecRaw(0, apply.Cmd{Argv: []string{"conntrackd", "-C", paths.ConntrackdConf, "-s"}}); r.Err == nil {
		st := parseConntrackd(r.Stdout)
		st.Kernel = ctstat.ReadKernel(c.Root())
		ct = &st
	}
	kea := ""
	if len(m.DhcpLans()) > 0 {
		if kea, err = unitActive(c, distro.Of(m.Distro).Unit("kea-dhcp4")); err != nil {
			return err
		}
	}
	repl := compareReplication(c, m, state, ct) // R-HA-36
	printReadiness(c, readiness(c, m, ka, pr.Code == 0, maintenanceOn(c), ct, kea, repl), ct, repl)
	if lines, ok := conntrackdLines(c); !ok {
		c.Println("conntrackd   not available")
	} else if len(lines) > 0 {
		c.Println("conntrackd")
		for _, l := range lines {
			c.Printf("  %s\n", l)
		}
	}
	if m.Ha.Shared != nil {
		return sharedStatus(c, m)
	}
	return nil
}

// ---- the shared WAN block (11.7)

// Guard is the guard's status file (11.10.3), read side. The numbers stay json.Number so they print as the guard wrote them.
type Guard struct {
	Phase      string      `json:"phase"`
	Hold       bool        `json:"hold"`
	Reason     string      `json:"reason"`
	Syncing    *string     `json:"syncing"`
	Ready      bool        `json:"ready"`
	ReadySince *float64    `json:"ready_since"`
	Mode       string      `json:"mode"`
	Delay      json.Number `json:"delay"`
	DelayBase  *float64    `json:"delay_base"`
	Window     *string     `json:"window"`
	Takebacks  json.Number `json:"takebacks"`
	Max        json.Number `json:"max"`
	Period     json.Number `json:"period"`
	Blocked    *string     `json:"blocked"`
	Failed     json.Number `json:"failed"`
	Time       float64     `json:"time"`
	WanPresent bool        `json:"wan_present"`
	Holder     string      `json:"holder"`
	LLPaths    []struct {
		Interface string   `json:"interface"`
		Up        bool     `json:"up"`
		LastSeen  *float64 `json:"last_seen"`
		PeerLL    *string  `json:"peer_ll"`
		Drops     int      `json:"drops"`
		Reason    string   `json:"reason"`
		Pin       string   `json:"pin"` // Q-HA-10: unpinned | pinned | mismatch | silent
	} `json:"ll_paths"`
	Damping *Damping         `json:"damping"` // R-HA-25 rule 6, R-HA-30: absent from a guard that has not ticked yet
	Witness *lease.StatusDoc `json:"witness"` // contract ha-lease 9.4: a witness pair only
	Clock   *Clock           `json:"clock"`   // R-HA-34: the peer's clock against this node's; absent until a reading exists
	Lease   *struct {
		Address string  `json:"address"`
		Gateway string  `json:"gateway"`
		Expires float64 `json:"expires"`
	} `json:"lease"`
}

// Damping is the "damping" object of the guard's status file: raw and damped state per path, the role-change limiter and the alarms.
type Damping struct {
	Paths []struct {
		Path        string  `json:"path"`
		Class       string  `json:"class"`
		Raw         bool    `json:"raw"`
		Damped      bool    `json:"damped"`
		Flapping    bool    `json:"flapping"`
		Penalty     float64 `json:"penalty"`
		Flaps       int     `json:"flaps"`
		TimeToReuse float64 `json:"time_to_reuse"`
		HoldUpLeft  float64 `json:"hold_up_left"`
	} `json:"paths"`
	FailSafe bool `json:"fail_safe"`
	Rolerate struct {
		Changes int      `json:"changes"`
		N       int      `json:"n"`
		Window  float64  `json:"window"`
		Tripped bool     `json:"tripped"`
		Until   *float64 `json:"until"`
	} `json:"rolerate"`
	Alarms []struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
	} `json:"alarms"`
}

// Clock is the "clock" object of the guard's status file (R-HA-34): the smoothed offset of the peer's clock (peer minus this node, seconds) per source.
type Clock struct {
	Offset     float64 `json:"offset"`
	RaiseAt    float64 `json:"raise_at"`
	ClearBelow float64 `json:"clear_below"`
	Sources    []struct {
		Source  string  `json:"source"`
		Offset  float64 `json:"offset"`
		Samples int     `json:"samples"`
		Age     float64 `json:"age"`
		Fresh   bool    `json:"fresh"`
		Raised  bool    `json:"raised"`
		RTT     float64 `json:"rtt"`
	} `json:"sources"`
	Alarms []struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
	} `json:"alarms"`
}

// printClock prints the peer-clock block of `dmzctl ha status` (R-HA-34): the worst smoothed offset, one line per source, the alarms.
func printClock(c *cli.Ctx, k *Clock) {
	dir := "in step with"
	switch {
	case k.Offset >= 0.05:
		dir = "ahead of"
	case k.Offset <= -0.05:
		dir = "behind"
	}
	abs := k.Offset
	if abs < 0 {
		abs = -abs
	}
	c.Printf("clock        peer %.1f s %s this node (an error from %.0f s, cleared below %.0f s)\n", abs, dir, k.RaiseAt, k.ClearBelow)
	for _, s := range k.Sources {
		line := fmt.Sprintf("  clock src  %-12s %+.3f s, %d readings", s.Source, s.Offset, s.Samples)
		if !s.Fresh {
			line = fmt.Sprintf("  clock src  %-12s no reading for %d s", s.Source, int64(s.Age+0.5))
		} else if s.Source == "channel" {
			line += fmt.Sprintf(", round trip %.0f ms", s.RTT*1000)
		}
		if s.Raised {
			line += ", DRIFT"
		}
		c.Println(line)
	}
	for _, a := range k.Alarms {
		c.Printf("  ALARM      %s: peer clock drift, %s\n", a.ID, a.Subject)
	}
}

func upDown(b bool) string {
	if b {
		return "up"
	}
	return "DOWN"
}

// printDamping prints the damping block of `dmzctl ha status`: raw and damped side by side, penalty, flaps, time to reuse, the limiter, the alarms.
func printDamping(c *cli.Ctx, d *Damping, ck *clock) {
	for _, p := range d.Paths {
		line := fmt.Sprintf("  path       %-12s raw %-4s damped %-4s penalty %.0f, %d drops", p.Path, upDown(p.Raw), upDown(p.Damped), p.Penalty, p.Flaps)
		switch {
		case p.Flapping:
			line += fmt.Sprintf(", FLAPPING: held not-up, %d s to reuse", int64(p.TimeToReuse+0.5))
		case p.Raw && !p.Damped:
			line += fmt.Sprintf(", in hold-up, %d s to go", int64(p.HoldUpLeft+0.5))
		}
		c.Println(line)
	}
	if d.FailSafe {
		c.Println("  fail-safe  no path is trusted (suppressed or in hold-up): this node does not promote and keeps its role")
	}
	rl := fmt.Sprintf("%d of %d in the last %d s", d.Rolerate.Changes, d.Rolerate.N, int64(d.Rolerate.Window))
	if d.Rolerate.Tripped {
		rl = "TRIPPED, this node does not initiate takeback"
		if d.Rolerate.Until != nil {
			rl += " until " + ck.when(*d.Rolerate.Until)
		}
		rl += " (`dmzctl ha rate-reset` clears it)"
	}
	c.Printf("  role rate  %s\n", rl)
	for _, a := range d.Alarms {
		c.Printf("  ALARM      %s: %s\n", a.ID, a.Subject)
	}
}

// ReadGuard reads the status file; nil when it is missing or not JSON.
func ReadGuard(c *cli.Ctx) *Guard {
	t, _ := ctlnet.ReadTrim(c, paths.HAGuardFile)
	if t == "" {
		return nil
	}
	var g Guard
	if json.Unmarshal([]byte(t), &g) != nil {
		return nil
	}
	return &g
}

// readPivot is the key=value lines of the last pivot, nil when there is none.
func readPivot(c *cli.Ctx) map[string]string {
	t, _ := ctlnet.ReadTrim(c, paths.HAPivotFile)
	if t == "" {
		return nil
	}
	out := map[string]string{}
	for _, l := range strings.Split(t, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = v
		}
	}
	return out
}

// leakCounter is the packets of a named counter of table inet dmz, and whether it could be read.
func leakCounter(c *cli.Ctx, name string) (int64, bool, error) {
	r, err := run(c, "nft", "-j", "list", "counter", "inet", "dmz", name)
	if err != nil {
		return 0, false, err
	}
	if r.Code != 0 {
		return 0, false, nil
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(r.Stdout), &doc) != nil {
		return 0, false, nil
	}
	for _, e := range doc.Nftables {
		raw, ok := e["counter"]
		if !ok {
			continue
		}
		var ct struct {
			Packets json.Number `json:"packets"`
		}
		if json.Unmarshal(raw, &ct) != nil {
			return 0, false, nil
		}
		if ct.Packets == "" {
			return 0, true, nil
		}
		n, err := ct.Packets.Int64()
		return n, err == nil, nil
	}
	return 0, false, nil
}

func (c2 *clock) when(ts float64) string {
	return time.Unix(int64(ts), 0).In(c2.loc).Format("2006-01-02 15:04:05")
}

type clock struct {
	now float64
	loc *time.Location
}

func nz(n json.Number) bool { f, _ := n.Float64(); return f != 0 }

func sharedStatus(c *cli.Ctx, m *model.Model) error {
	sh := m.Ha.Shared
	g := ReadGuard(c)
	nowT := c.Now()
	ck := &clock{now: float64(nowT.UnixNano()) / 1e9, loc: nowT.Location()}
	now := ck.now
	c.Println("shared WAN")
	present := "absent on this node"
	if g != nil && g.WanPresent {
		present = "present"
	}
	c.Printf("  device     %s (macvlan on %s, MAC %s) %s\n", m.Wan.Name, sh.Underlay, sh.Mac, present)
	unit, err := unitActive(c, "dmz-ha-guard")
	if err != nil {
		return err
	}
	if g == nil {
		c.Printf("  guard      %s; no status yet\n", unit)
	} else {
		age := now - g.Time
		stale := ""
		if age > 5 {
			stale = fmt.Sprintf("  (status file %d s old: guard not running?)", int64(age))
		}
		c.Printf("  guard      %s%s\n", g.Phase, stale)
		if g.Hold {
			c.Printf("  hold       ON: %s\n", g.Reason)
		} else if g.Reason != "" { // R-SW-13: with the hold off the reason is why the last hold ended, not a current state (report-80)
			c.Printf("  hold       off (ended: %s)\n", g.Reason)
		} else {
			c.Println("  hold       off")
		}
		if g.Syncing != nil && *g.Syncing != "" {
			c.Printf("  syncing    %s\n", *g.Syncing)
		}
		if g.Ready && g.ReadySince != nil && *g.ReadySince != 0 {
			c.Printf("  ready      yes, for %d s\n", int64(now-*g.ReadySince))
		} else {
			c.Println("  ready      no")
		}
		c.Printf("  wan holder %s\n", g.Holder)
		if g.Damping != nil {
			printDamping(c, g.Damping, ck)
		}
		for _, p := range g.LLPaths { // Q-HA-9, R-SW-36: every link-local path on its own line
			st, peer := "DOWN", "-"
			if p.Up {
				st = "up"
			}
			if p.PeerLL != nil {
				peer = *p.PeerLL
			}
			line := fmt.Sprintf("  ll path    %s %s, peer %s, %d dropped", p.Interface, st, peer, p.Drops)
			if p.Pin != "" {
				line += ", key " + p.Pin
			}
			if p.LastSeen != nil && *p.LastSeen != 0 {
				line += fmt.Sprintf(", last heard %d s ago", int64(now-*p.LastSeen))
			}
			if !p.Up && p.Reason != "" {
				line += " (" + p.Reason + ")"
			}
			c.Println(line)
		}
		if g.Lease != nil {
			gw := g.Lease.Gateway
			if gw == "" {
				gw = "?"
			}
			left := int64(g.Lease.Expires - now)
			in := "EXPIRED"
			if left > 0 {
				in = fmt.Sprintf("in %d s", left)
			}
			c.Printf("  lease      %s via %s, expires %s (%s)\n", g.Lease.Address, gw, ck.when(g.Lease.Expires), in)
		} else {
			c.Println("  lease      none yet")
		}
		tb := fmt.Sprintf("%s of %s automatic in the last %s s; mode %s", g.Takebacks, g.Max, g.Period, g.Mode)
		if g.Mode == "delay" {
			tb += fmt.Sprintf(", delay %s s", g.Delay)
			if nz(g.Failed) {
				tb += fmt.Sprintf(" (doubled %sx after failed takebacks)", g.Failed)
			}
		}
		if g.Mode == "window" {
			tb += ", window " + optStr(g.Window)
		}
		c.Printf("  takebacks  %s\n", tb)
		// a guard that was not reloaded after a config change is visible here
		wantWin, haveWin := "", ""
		if sh.TakebackMode == "window" && sh.TakebackWindow != nil {
			wantWin = *sh.TakebackWindow
		}
		if g.Mode == "window" && g.Window != nil {
			haveWin = *g.Window
		}
		haveDelay := float64(sh.TakebackDelay)
		if g.DelayBase != nil {
			haveDelay = *g.DelayBase
		}
		if sh.TakebackMode != g.Mode || wantWin != haveWin || float64(sh.TakebackDelay) != haveDelay {
			want := fmt.Sprintf(" %d s", sh.TakebackDelay)
			if sh.TakebackMode == "window" {
				want = " " + wantWin
			}
			c.Printf("  STALE      the configuration says takeback %s%s, the running guard uses %s: `systemctl reload dmz-ha-guard`\n", sh.TakebackMode, want, g.Mode)
		}
		if g.Blocked != nil && *g.Blocked != "" {
			c.Printf("  takeback   %s\n", *g.Blocked)
		}
	}
	if pv := readPivot(c); len(pv) > 0 {
		ms := ""
		if v, ok := pv["ms"]; ok && v != "-" {
			ms = fmt.Sprintf(", %s ms from the notify to the first DHCP ACK", v)
		}
		at := "?"
		if f, err := parseFloat(pv["notify"]); err == nil {
			at = ck.when(f)
		}
		addr := pv["addr"]
		if addr == "" {
			addr = "-"
		}
		c.Printf("  last pivot to %s at %s%s; lease %s; address %s\n", pyGet(pv, "dir"), at, ms, pyGet(pv, "lease"), addr)
	} else {
		c.Println("  last pivot none since boot")
	}
	garp, ok := ctlnet.ReadTrim(c, paths.HAGarpFile)
	if !ok {
		garp = "0"
	}
	c.Printf("  gratuitous ARPs  %s since the last pivot to active\n", garp)
	printSync(c) // Q-HA-12: the sync switch and the last results
	mc, ok, err := leakCounter(c, "wan_mcast")
	if err != nil {
		return err
	}
	switch {
	case !ok:
		c.Println("  multicast on the WAN      unknown (nft counter wan_mcast not readable)")
	case mc == 0:
		c.Printf("  multicast on the WAN      %d packets dropped\n", mc)
	default:
		c.Printf("  multicast on the WAN      %d packets dropped  <-- something on this box talks multicast to the ISP side\n", mc)
	}
	leak, ok, err := leakCounter(c, "ha_leak")
	if err != nil {
		return err
	}
	switch {
	case !ok:
		c.Println("  HA signalling on the WAN  unknown (nft counter ha_leak not readable)")
	case leak == 0:
		c.Printf("  HA signalling on the WAN  %d packets\n", leak)
	default:
		c.Printf("  HA signalling on the WAN  %d packets  <-- DEFECT (R-SW-2)\n", leak)
	}
	return nil
}

func optStr(s *string) string {
	if s == nil {
		return "None"
	}
	return *s
}

func pyGet(m map[string]string, k string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return "None"
}

var floatRE = regexp.MustCompile(`^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$`)

func parseFloat(s string) (float64, error) {
	if !floatRE.MatchString(s) {
		return 0, errors.New("not a number")
	}
	var f float64
	_, err := fmt.Sscan(strings.TrimSpace(s), &f)
	return f, err
}

// ---- takeback, maintenance, failover

func haOn(c *cli.Ctx, a *cli.Args) (*model.Model, error) {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return nil, err
	}
	if m.Ha == nil {
		return nil, cli.Errorf("HA is not configured on this node")
	}
	return m, nil
}

func runTakeback(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if m.Ha == nil || m.Ha.Shared == nil {
		return c.Failf("takeback needs ha.wan.shared (an HA pair with one shared WAN port)")
	}
	ans, err := GuardCall(c, map[string]any{"cmd": "takeback", "reset": a.Bool("reset")})
	if err != nil {
		return c.Fail(err)
	}
	c.Println(ans.Message)
	if ans.OK {
		return 0
	}
	return 1
}

// runRateReset is the operator's reset of the role-change limiter (R-HA-30): one guard request.
func runRateReset(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if m.Ha == nil { // Q-HA-29: every HA node, a VIP pair included: its guard holds the limiter too (R-HA-30, R-HA-33)
		return c.Failf("rate-reset needs HA: this node has no ha: section (the guard holds the role-change limiter)")
	}
	ans, err := GuardCall(c, map[string]any{"cmd": "ratelimit", "reset": true})
	if err != nil {
		return c.Fail(err)
	}
	c.Println(ans.Message)
	if ans.OK {
		return 0
	}
	return 1
}

// runResync is `dmzctl ha resync` (R-HA-35): conntrackd's start-time role step, run by hand. It prints the lines the step logs.
func runResync(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	r, err := run(c, paths.ConntrackdRole, "--print")
	if err != nil {
		return c.Failf("%v (is HA applied on this node? `dmzctl apply` renders the step)", err)
	}
	c.Printf("%s", r.Stdout)
	if r.Code != 0 {
		c.Printf("%s", r.Stderr)
		return 1
	}
	c.Println("the peer answers within seconds; `dmzctl ha status` compares the counts")
	return 0
}

func setMaintenance(c *cli.Ctx, mode string) error {
	path := c.RP(paths.HAMaintFile)
	data := "0\n"
	if mode == "on" {
		data = "1\n"
	}
	err := os.MkdirAll(filepath.Dir(path), 0o755)
	if err == nil {
		err = os.WriteFile(path, []byte(data), 0o644)
	}
	if err != nil {
		return cli.Errorf("cannot write %s: %s (run as root)", path, ctlnet.Errno(err))
	}
	c.Printf("maintenance %s: keepalived re-evaluates priority within a few seconds\n", mode)
	return nil
}

func runMaintenance(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	if err := setMaintenance(c, a.Str("mode")); err != nil {
		return c.Fail(err)
	}
	return 0
}

func runFailover(c *cli.Ctx, a *cli.Args) int {
	if _, err := haOn(c, a); err != nil {
		return c.Fail(err)
	}
	wait := a.Int("wait")
	state := ctlnet.ReadHAState(c)
	if state == "BACKUP" || state == "FAULT" {
		c.Printf("this node is already %s; nothing to fail over\n", state)
		return 0
	}
	if err := setMaintenance(c, "on"); err != nil {
		return c.Fail(err)
	}
	for i := 0; i < wait; i++ {
		Sleep(time.Second)
		state = ctlnet.ReadHAState(c)
		if state != "" && state != "MASTER" {
			break
		}
	}
	done := state != "" && state != "MASTER"
	if done {
		c.Printf("failover complete: this node is now %s\n", state)
	} else {
		if state == "" {
			state = "unknown"
		}
		c.Printf("still %s after %ds; check `dmzctl ha status` and the peer (it may be down or at lower priority)\n", state, wait)
	}
	c.Println("maintenance remains ON; run `dmzctl ha maintenance off` to let this node take over again")
	if done {
		return 0
	}
	return 1
}
