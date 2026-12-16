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

// rings is `ethtool -g DEV`: the current RX and TX ring sizes and the NIC's maximums (0 when not printed: the NIC has no settable rings).
type rings struct{ rx, tx, maxRX, maxTX int64 }

// parseRings reads `ethtool -g DEV`.
func parseRings(out string) rings {
	var r rings
	cur := false
	for _, ln := range strings.Split(out, "\n") {
		s := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(s, "Pre-set maximums"):
			cur = false
			continue
		case strings.HasPrefix(s, "Current hardware settings"):
			cur = true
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
		switch {
		case k == "RX" && cur:
			r.rx = n
		case k == "TX" && cur:
			r.tx = n
		case k == "RX":
			r.maxRX = n
		case k == "TX":
			r.maxTX = n
		}
	}
	return r
}

// tuneStep is one change: the ethtool argv, the setting it serves (`tso=off`, `ring-rx=4096`), whether the configuration asked for it (else it puts
// back the device's own value), and the line that says why.
type tuneStep struct {
	argv       []string
	setting    string
	configured bool
	why        string
}

// tuneResult is the outcome of one configured setting (R-NET-16): applied, already (the NIC had it), refused (the NIC cannot: [fixed], no such
// feature, a ring above its maximum or no settable rings), failed (ethtool refused) or not-applied (ethtool accepted, the NIC kept its value).
type tuneResult struct {
	Setting string `json:"setting"`
	State   string `json:"state"`
	Why     string `json:"why,omitempty"`
}

// tunePlan is what has to change on dev, and the configured settings the NIC cannot take: each listed feature to its setting or its recorded value,
// the rings likewise. A [fixed] or unreported feature is never touched; when the configuration asked for it, it is refused with the reason.
func tunePlan(dev string, set map[string]bool, ringRX, ringTX int64, rec nicRecord, now, fixed map[string]bool, cur rings) ([]tuneStep, []tuneResult) {
	onoff := map[bool]string{true: "on", false: "off"}
	var steps []tuneStep
	var res []tuneResult
	for _, f := range nicfeat.List {
		want, configured := set[f.Short]
		setting := f.Short + "=" + onoff[want]
		have, reported := now[f.Short]
		if !reported || fixed[f.Short] {
			if configured {
				why := "the NIC does not have this feature"
				if reported {
					why = "the driver has it fixed " + onoff[have]
				}
				if reported && have == want {
					res = append(res, tuneResult{setting, "already", why})
				} else {
					res = append(res, tuneResult{setting, "refused", why})
				}
			}
			continue
		}
		why := "configured"
		if !configured {
			v, ok := rec.Features[f.Short]
			if !ok || rec.Fixed[f.Short] {
				continue
			}
			want, why = v, "the device's own value"
			setting = f.Short + "=" + onoff[want]
		}
		if want != have {
			steps = append(steps, tuneStep{[]string{"ethtool", "-K", dev, f.Short, onoff[want]}, setting, configured, setting + " (" + why + ")"})
		} else if configured {
			res = append(res, tuneResult{setting, "already", ""})
		}
	}
	for _, r := range []struct {
		name                    string
		want, own, current, max int64
	}{{"rx", ringRX, rec.RingRX, cur.rx, cur.maxRX}, {"tx", ringTX, rec.RingTX, cur.tx, cur.maxTX}} {
		want, why, configured := r.want, "configured", r.want != 0
		setting := "ring-" + r.name + "=" + strconv.FormatInt(want, 10)
		if configured && r.current == 0 {
			res = append(res, tuneResult{setting, "refused", "the NIC has no settable " + r.name + " ring"})
			continue
		}
		if configured && r.max != 0 && want > r.max {
			res = append(res, tuneResult{setting, "refused", "above the NIC's maximum " + strconv.FormatInt(r.max, 10)})
			continue
		}
		if !configured {
			want, why = r.own, "the device's own value"
			setting = "ring-" + r.name + "=" + strconv.FormatInt(want, 10)
		}
		switch {
		case want != 0 && r.current != 0 && want != r.current:
			steps = append(steps, tuneStep{[]string{"ethtool", "-G", dev, r.name, strconv.FormatInt(want, 10)}, setting, configured, "ring " + r.name + " " + strconv.FormatInt(want, 10) + " (" + why + ")"})
		case configured:
			res = append(res, tuneResult{setting, "already", ""})
		}
	}
	return steps, res
}

// verify is the outcome of the steps that ran, read back from the NIC: a configured setting the NIC did not take is not-applied.
func verify(steps []tuneStep, ran map[int]string, now map[string]bool, cur rings) []tuneResult {
	var res []tuneResult
	for i, s := range steps {
		if !s.configured {
			continue
		}
		if msg, failed := ran[i]; failed {
			res = append(res, tuneResult{s.setting, "failed", msg})
			continue
		}
		k, v, _ := strings.Cut(s.setting, "=")
		ok := true
		switch k {
		case "ring-rx":
			ok = strconv.FormatInt(cur.rx, 10) == v
		case "ring-tx":
			ok = strconv.FormatInt(cur.tx, 10) == v
		default:
			ok = now[k] == (v == "on")
		}
		if ok {
			res = append(res, tuneResult{s.setting, "applied", ""})
		} else {
			res = append(res, tuneResult{s.setting, "not-applied", "ethtool accepted it, the NIC kept its value"})
		}
	}
	return res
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

// NICTuneStatus is where `ifconfig tune` reports, per device, the outcome of each configured setting; dmzctl doctor reads it (AL-NET-10).
const NICTuneStatus = "/run/dmz/nic-tune"

// TuneStatus is one device's report.
type TuneStatus struct {
	Dev     string       `json:"dev"`
	MAC     string       `json:"mac"`
	Time    string       `json:"time"`
	Results []tuneResult `json:"results"`
}

// Problems is the configured settings the NIC did not take, as text (empty: every configured setting is in place).
func (s TuneStatus) Problems() []string {
	var out []string
	for _, r := range s.Results {
		if r.State == "refused" || r.State == "failed" || r.State == "not-applied" {
			out = append(out, r.Setting+" "+r.State+": "+r.Why)
		}
	}
	return out
}

func runTune(c *cli.Ctx, a *cli.Args) int {
	dev := a.Str("nic")
	set, ringRX, ringTX, bad := parseSettings(a.List("setting"))
	if bad != "" {
		return c.Failf("ifconfig tune: %q is not FEATURE=on|off or ring-rx=N / ring-tx=N", bad)
	}
	st := TuneStatus{Dev: dev, Time: time.Now().UTC().Format(time.RFC3339)}
	defer func() {
		if b, err := json.MarshalIndent(st, "", "  "); err == nil && os.MkdirAll(c.RP(NICTuneStatus), 0o755) == nil {
			_ = os.WriteFile(c.RP(filepath.Join(NICTuneStatus, dev+".json")), append(b, '\n'), 0o644)
		}
	}()
	mac, err := os.ReadFile(c.RP("/sys/class/net/" + dev + "/address"))
	if err != nil {
		c.Printf("%s: no such device: nothing to tune\n", dev)
		for k, v := range set {
			st.Results = append(st.Results, tuneResult{k + "=" + map[bool]string{true: "on", false: "off"}[v], "refused", "no such device"})
		}
		return 0
	}
	st.MAC = strings.TrimSpace(string(mac))
	run := func(argv ...string) string { return c.ExecRaw(15*time.Second, apply.Cmd{Argv: argv}).Stdout }
	now, fixed := parseFeatures(run("ethtool", "-k", dev))
	cur := parseRings(run("ethtool", "-g", dev))
	path := c.RP(filepath.Join(NICDefaults, dev+".json"))
	var rec nicRecord
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &rec) != nil || rec.MAC != st.MAC {
		// first contact with this NIC (a device name now on another NIC is a first contact too): its values now are its own
		rec = nicRecord{MAC: st.MAC, Features: now, Fixed: fixed, RingRX: cur.rx, RingTX: cur.tx}
		if out, err := json.MarshalIndent(rec, "", "  "); err == nil {
			if os.MkdirAll(filepath.Dir(path), 0o755) == nil {
				_ = os.WriteFile(path, append(out, '\n'), 0o644)
			}
		}
	}
	steps, res := tunePlan(dev, set, ringRX, ringTX, rec, now, fixed, cur)
	ran := map[int]string{}
	for i, s := range steps {
		if r := c.ExecRaw(15*time.Second, apply.Cmd{Argv: s.argv}); r.Err != nil || r.Code != 0 {
			msg := strings.TrimSpace(r.Stderr)
			if msg == "" && r.Err != nil {
				msg = r.Err.Error()
			}
			ran[i] = "ethtool: " + msg
			continue
		}
		c.Printf("%s: %s\n", dev, s.why)
	}
	if len(steps) > 0 { // read back: a driver can accept a change and keep its value
		now, _ = parseFeatures(run("ethtool", "-k", dev))
		cur = parseRings(run("ethtool", "-g", dev))
	}
	st.Results = append(res, verify(steps, ran, now, cur)...)
	for _, p := range st.Problems() {
		c.Printf("%s: %s (AL-NET-10)\n", dev, p) // the unit's output: the journal
	}
	return 0
}

// featuresSpec is `dmzctl ifconfig features [NIC...]` (R-NET-16): what each device can tune, read-only.
func featuresSpec() *cli.Spec {
	return &cli.Spec{Name: "features", Root: cli.RootNone, Help: "what each device's hardware features and rings are, and which can be changed (read-only)",
		Args: []*cli.Arg{{Name: "nic", N: cli.Star, Help: "the devices (default: every physical NIC)"}},
		Run:  runFeatures}
}

func runFeatures(c *cli.Ctx, a *cli.Args) int {
	devs := a.List("nic")
	if len(devs) == 0 {
		ents, _ := os.ReadDir(c.RP("/sys/class/net"))
		for _, e := range ents {
			if _, err := os.Stat(c.RP("/sys/class/net/" + e.Name() + "/device")); err == nil {
				devs = append(devs, e.Name())
			}
		}
	}
	keyOf := map[string]string{}
	for _, f := range nicfeat.List {
		keyOf[f.Short] = f.Key
	}
	for _, d := range devs {
		r := c.ExecRaw(15*time.Second, apply.Cmd{Argv: []string{"ethtool", "-k", d}})
		if r.Err != nil || r.Code != 0 {
			c.Printf("%s: ethtool cannot read it (%s)\n\n", d, strings.TrimSpace(r.Stderr))
			continue
		}
		now, fixed := parseFeatures(r.Stdout)
		c.Printf("%s\n", d)
		for _, f := range nicfeat.List {
			v, ok := now[f.Short]
			switch {
			case !ok:
				c.Printf("  %-22s -    not on this NIC\n", f.Key)
			case fixed[f.Short]:
				c.Printf("  %-22s %-4s fixed by the driver\n", f.Key, map[bool]string{true: "on", false: "off"}[v])
			default:
				c.Printf("  %-22s %-4s can be changed\n", f.Key, map[bool]string{true: "on", false: "off"}[v])
			}
		}
		g := parseRings(c.ExecRaw(15*time.Second, apply.Cmd{Argv: []string{"ethtool", "-g", d}}).Stdout)
		if g.rx == 0 && g.tx == 0 {
			c.Printf("  %-22s not settable on this NIC\n", "ring")
		} else {
			c.Printf("  %-22s rx %d (max %d), tx %d (max %d)\n", "ring", g.rx, g.maxRX, g.tx, g.maxTX)
		}
		c.Printf("\n")
	}
	return 0
}
