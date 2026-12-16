// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/nicfeat"
)

// NICDefaults is where `ifconfig tune` keeps each device's own feature and ring values, recorded the first time it touches the device (R-NET-16).
const NICDefaults = "/var/lib/dmz/nic-defaults"

// tuneSpec is `dmzctl ifconfig tune DEV SETTING...` (Q-LINK-5, R-NET-16), the command dmz-nic-tune.service runs per device. Each feature of the
// fixed list is set to its SETTING (`gro=off`), or, when no SETTING names it, back to the value the device had before dmzd first touched it; so
// a key removed, or an apply rolled back, gives the NIC back its own value. Always best effort: it exits 0 and says what it could not set.
func tuneSpec() *cli.Spec {
	return &cli.Spec{Name: "tune", Root: cli.RootYes, Help: "set a device's hardware features and rings (what dmz-nic-tune.service runs)",
		Args: []*cli.Arg{{Name: "nic", N: cli.One, Help: "the device"},
			{Name: "setting", N: cli.Star, Help: "FEATURE=on|off (gro gso tso lro rx tx rxvlan txvlan rx-udp-gro-forwarding), ring-rx=N, ring-tx=N"}},
		Run: runTune}
}

// nicRecord is a device's own values, as `ethtool -k` and `ethtool -g` printed them before dmzd changed anything.
type nicRecord struct {
	MAC      string          `json:"mac"`
	Features map[string]bool `json:"features"` // by the ethtool -K name
	Fixed    map[string]bool `json:"fixed,omitempty"`
	RingRX   int64           `json:"ring_rx,omitempty"`
	RingTX   int64           `json:"ring_tx,omitempty"`
}

// parseFeatures reads `ethtool -k DEV`: the fixed list's features by their -K name, and which of them are [fixed].
func parseFeatures(out string) (map[string]bool, map[string]bool) {
	long := map[string]string{}
	for _, f := range nicfeat.List {
		long[f.Long] = f.Short
	}
	on, fixed := map[string]bool{}, map[string]bool{}
	for _, ln := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), ":")
		short, known := long[k]
		if !ok || !known {
			continue
		}
		v = strings.TrimSpace(v)
		on[short] = strings.HasPrefix(v, "on")
		fixed[short] = strings.Contains(v, "[fixed]")
	}
	return on, fixed
}

// parseRings reads `ethtool -g DEV`: the current RX and TX ring sizes (0 when not printed).
func parseRings(out string) (rx, tx int64) {
	cur := false
	for _, ln := range strings.Split(out, "\n") {
		s := strings.TrimSpace(ln)
		if strings.HasPrefix(s, "Current hardware settings") {
			cur = true
			continue
		}
		if !cur {
			continue
		}
		k, v, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "RX":
			rx = n
		case "TX":
			tx = n
		}
	}
	return rx, tx
}

// tuneStep is one change: the ethtool argv and the line that says why.
type tuneStep struct {
	argv []string
	why  string
}

// tunePlan is what has to change on dev: each listed feature to its setting or its recorded value, the rings likewise. Features the driver has
// [fixed], or that the device does not report, are left alone.
func tunePlan(dev string, set map[string]bool, ringRX, ringTX int64, rec nicRecord, now map[string]bool, fixed map[string]bool, curRX, curTX int64) []tuneStep {
	onoff := map[bool]string{true: "on", false: "off"}
	var steps []tuneStep
	for _, f := range nicfeat.List {
		cur, reported := now[f.Short]
		if !reported || fixed[f.Short] {
			continue
		}
		want, configured := set[f.Short]
		why := "configured"
		if !configured {
			v, ok := rec.Features[f.Short]
			if !ok || rec.Fixed[f.Short] {
				continue
			}
			want, why = v, "the device's own value"
		}
		if want != cur {
			steps = append(steps, tuneStep{[]string{"ethtool", "-K", dev, f.Short, onoff[want]}, f.Short + " " + onoff[want] + " (" + why + ")"})
		}
	}
	for _, r := range []struct {
		name               string
		want, own, current int64
	}{{"rx", ringRX, rec.RingRX, curRX}, {"tx", ringTX, rec.RingTX, curTX}} {
		want, why := r.want, "configured"
		if want == 0 {
			want, why = r.own, "the device's own value"
		}
		if want != 0 && r.current != 0 && want != r.current {
			steps = append(steps, tuneStep{[]string{"ethtool", "-G", dev, r.name, strconv.FormatInt(want, 10)}, "ring " + r.name + " " + strconv.FormatInt(want, 10) + " (" + why + ")"})
		}
	}
	return steps
}

// parseSettings reads the SETTING arguments: FEATURE=on|off of the fixed list, ring-rx=N, ring-tx=N; ok is false with the bad one.
func parseSettings(args []string) (set map[string]bool, rx, tx int64, bad string) {
	set = map[string]bool{}
	short := map[string]bool{}
	for _, f := range nicfeat.List {
		short[f.Short] = true
	}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		switch {
		case ok && short[k] && (v == "on" || v == "off"):
			set[k] = v == "on"
		case ok && (k == "ring-rx" || k == "ring-tx"):
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 || n > 65536 {
				return nil, 0, 0, a
			}
			if k == "ring-rx" {
				rx = n
			} else {
				tx = n
			}
		default:
			return nil, 0, 0, a
		}
	}
	return set, rx, tx, ""
}

func runTune(c *cli.Ctx, a *cli.Args) int {
	dev := a.Str("nic")
	set, ringRX, ringTX, bad := parseSettings(a.List("setting"))
	if bad != "" {
		return c.Failf("ifconfig tune: %q is not FEATURE=on|off or ring-rx=N / ring-tx=N", bad)
	}
	mac, err := os.ReadFile(c.RP("/sys/class/net/" + dev + "/address"))
	if err != nil {
		c.Printf("%s: no such device: nothing to tune\n", dev)
		return 0
	}
	run := func(argv ...string) string { return c.ExecRaw(15*time.Second, apply.Cmd{Argv: argv}).Stdout }
	now, fixed := parseFeatures(run("ethtool", "-k", dev))
	curRX, curTX := parseRings(run("ethtool", "-g", dev))
	path := c.RP(filepath.Join(NICDefaults, dev+".json"))
	var rec nicRecord
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &rec) != nil || rec.MAC != strings.TrimSpace(string(mac)) {
		// first contact with this NIC (a device name now on another NIC is a first contact too): its values now are its own
		rec = nicRecord{MAC: strings.TrimSpace(string(mac)), Features: now, Fixed: fixed, RingRX: curRX, RingTX: curTX}
		if out, err := json.MarshalIndent(rec, "", "  "); err == nil {
			if os.MkdirAll(filepath.Dir(path), 0o755) == nil {
				_ = os.WriteFile(path, append(out, '\n'), 0o644)
			}
		}
	}
	for _, s := range tunePlan(dev, set, ringRX, ringTX, rec, now, fixed, curRX, curTX) {
		if r := c.ExecRaw(15*time.Second, apply.Cmd{Argv: s.argv}); r.Err != nil || r.Code != 0 {
			c.Printf("%s: could not set %s: %s\n", dev, s.why, strings.TrimSpace(r.Stderr))
			continue
		}
		c.Printf("%s: %s\n", dev, s.why)
	}
	return 0
}
