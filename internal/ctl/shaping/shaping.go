// SPDX-License-Identifier: GPL-2.0-only

// Package shaping is `dmzctl shaping status | sample` (F-1, Q-NET-5; R-CLI-50): what the WAN's CAKE shaper is doing, read-only, and the sampler of the
// passive peak that the status shows. `shaping measure` and `shaping setup` are future improvements (F-15) and do not exist.
package shaping

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/shaping"
)

func init() { cli.Register(Spec()) }

// Spec is the `shaping` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "shaping", Root: cli.RootYes, Help: "WAN traffic shaping (CAKE): status",
		Desc: "dmzctl shaping status | sample: the CAKE shaper of wan.shaping (schema 2).\n\n" +
			"  dmzctl shaping status    the configured rates, the qdiscs and the IFB device on the node, the HA role, the highest rate the WAN counters showed\n" +
			"  dmzctl shaping sample    take one reading of the WAN counters for that peak (the timer does it every minute while the node shapes)\n",
		Subs: []*cli.Spec{
			{Name: "status", Help: "configured rates, qdiscs, IFB device, seen-up-to peak", Run: runStatus},
			{Name: "sample", Help: "record one reading of the WAN counters (run by a timer)", Run: runSample},
		},
	}
}

var (
	bandwidthRE = regexp.MustCompile(`bandwidth ([0-9.]+[KMGT]?bit)`)
	cakeRE      = regexp.MustCompile(`(?m)^qdisc cake `)
)

// qdiscState is what `tc qdisc show dev X` says: whether a cake qdisc is the root and its bandwidth as tc prints it.
func qdiscState(out string) (cake bool, bandwidth string) {
	if !cakeRE.MatchString(out) {
		return false, ""
	}
	if m := bandwidthRE.FindStringSubmatch(out); m != nil {
		return true, m[1]
	}
	return true, ""
}

// redirects reports whether `tc filter show dev wan parent ffff:` holds a mirred redirect to the IFB device.
func redirects(out, ifb string) bool {
	return strings.Contains(out, "mirred") && strings.Contains(out, ifb)
}

// expectShaping is whether this node should be shaping: always without HA, and with HA only in the MASTER state (R-HA-40).
func expectShaping(m *model.Model, role string) bool { return m.Ha == nil || role == "MASTER" }

func runStatus(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	sh := m.Wan.Shaping
	wan := m.ShapedInterface()
	ifb := shaping.IFBName(wan)
	tcShow := func(argv ...string) string {
		out, _ := c.Exec(0, append([]string{"tc"}, argv...)...)
		return out
	}
	eg, egBw := qdiscState(tcShow("qdisc", "show", "dev", wan))
	ig, igBw := qdiscState(tcShow("qdisc", "show", "dev", ifb))
	redir := redirects(tcShow("filter", "show", "dev", wan, "parent", "ffff:"), ifb)
	role := ""
	if m.Ha != nil {
		role = ctlnet.ReadHAState(c)
	}
	if sh == nil {
		c.Println("wan.shaping is not set: no shaping is configured.")
		if eg || ig || redir {
			c.Printf("note: a cake qdisc or the redirect to %s is present on %s; this node was shaped by an earlier configuration (reboot, or `tc qdisc del dev %s root`).\n", ifb, wan, wan)
		}
		return 0
	}
	c.Printf("WAN shaping (CAKE) on %s\n", wan)
	c.Printf("  configured:  down %s, up %s, overhead %s, nat %s, ack-filter %s\n", sh.Down, sh.Up, sh.Overhead, yesNo(sh.NAT), yesNo(sh.AckFilter))
	if m.Ha != nil {
		if role == "" {
			role = "unknown"
		}
		c.Printf("  HA role:     %s (only the active node shapes)\n", role)
	}
	want := expectShaping(m, role)
	c.Printf("  egress:      %s\n", state(eg, egBw, "root cake on "+wan, want))
	c.Printf("  ingress:     %s\n", state(ig, igBw, "cake on "+ifb, want))
	c.Printf("  redirect:    %s\n", map[bool]string{true: "present", false: "absent"}[redir]+expectNote(redir, want))
	c.Println("  " + seenLine(c))
	if want && !(eg && ig && redir) {
		c.Println("  the shaper is configured for this node but not fully in place: run `/usr/lib/dmz/shaping.sh reapply` or `dmzctl apply`")
		return 1
	}
	if !want && (eg || ig || redir) {
		c.Println("  this node is not active but still shapes: run `/usr/lib/dmz/shaping.sh reapply`")
		return 1
	}
	return 0
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func expectNote(present, want bool) string {
	switch {
	case present && !want:
		return " (not expected: this node is not active)"
	case !present && !want:
		return " (as expected: this node is not active)"
	}
	return ""
}

func state(present bool, bw, what string, want bool) string {
	s := "absent"
	if present {
		s = "present, " + what
		if bw != "" {
			s += ", bandwidth " + bw
		}
	}
	return s + expectNote(present, want)
}

func seenLine(c *cli.Ctx) string {
	b, err := os.ReadFile(c.RP(paths.ShapingSeen))
	if err != nil {
		return "seen up to: no samples yet (the sampler runs every minute while the node shapes)"
	}
	d, u, ok := shaping.Parse(b).Peak()
	if !ok {
		return "seen up to: no samples yet (the sampler runs every minute while the node shapes)"
	}
	return fmt.Sprintf("seen up to:  down %s, up %s over the last %d days (a lower bound of the line speed: a link never saturated never shows its ceiling)",
		shaping.HumanRate(d), shaping.HumanRate(u), shaping.Window)
}

func readCounter(c *cli.Ctx, iface, name string) (uint64, error) {
	b, err := os.ReadFile(c.RP("/sys/class/net/" + iface + "/statistics/" + name))
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

// runSample is the timer's job (R-CLI-50): fold one reading of the counters into the state file.
func runSample(c *cli.Ctx, a *cli.Args) int {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if m.Wan.Shaping == nil {
		return 0
	}
	wan := m.ShapedInterface()
	rx, err1 := readCounter(c, wan, "rx_bytes")
	tx, err2 := readCounter(c, wan, "tx_bytes")
	if err1 != nil || err2 != nil {
		return c.Failf("cannot read the counters of %s", wan)
	}
	p := c.RP(paths.ShapingSeen)
	var prev shaping.Seen
	if b, err := os.ReadFile(p); err == nil {
		prev = shaping.Parse(b)
	}
	next := shaping.Observe(prev, wan, rx, tx, c.Now())
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return c.Failf("cannot write %s: %s", p, ctlnet.Errno(err))
	}
	if err := os.WriteFile(p, next.JSON(), 0o644); err != nil {
		return c.Failf("cannot write %s: %s", p, ctlnet.Errno(err))
	}
	return 0
}
