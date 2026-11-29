// SPDX-License-Identifier: GPL-2.0-only

// Package boothealth is the boot check (R-ALERT-9, Q-ALERT-2): once a boot has finished, it reads that boot from systemd's own journal records and
// says how long each stage took, which known stalls and degradations it shows (AL-BOOT-1 to 7) and what to do about them. The daemon runs it once per boot
// and feeds the alert engine and /metrics; `dmzctl doctor` runs it for its boot section (R-DOC-8). It is the Go form of the rig's tests/rig/sysdscan.py,
// whose startup parser it ports; the rig keeps its scan as a cross-check.
package boothealth

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// systemd's message ids (sd-messages.h).
const (
	msgStarting = "7d4958e842da4a758f6c1cdc7b36dcc5"
	msgStarted  = "39f53479d3a045ac8e11786248231fbf"
	msgFailed   = "be02cf6855d2428ba40df7e9d022f03d"
	msgFinished = "b07a249cd024414a82dd00cd181378ff"
)

// The thresholds (Q-ALERT-2: constants first; config keys only if a field unit needs them).
const (
	// OnlineLimit is AL-BOOT-1: network-online.target this long after systemd-networkd began to start (R-SW-45 caps wait-online at 10 s, plus 5 s).
	OnlineLimit = 15.0
	// PreNetworkdLimit is AL-BOOT-6: userspace to systemd-networkd's start.
	PreNetworkdLimit = 20.0
	// FlushMinSeconds and FlushPerThousand are AL-BOOT-3: journald's flush of the runtime journal took at least FlushMinSeconds and more than
	// FlushPerThousand seconds per 1000 entries.
	FlushMinSeconds  = 1.0
	FlushPerThousand = 1.0
	// MountLimit is AL-BOOT-3: a mount or a filesystem check that took longer.
	MountLimit = 5.0
	// BootTail is how long after "Startup finished" a unit's start still counts as part of the startup (the dmzd stack settles).
	BootTail = 60.0
	// networkd is the unit the online and pre-networkd times are measured from (owner, 2026-11-28).
	networkd = "systemd-networkd.service"
)

// The alert ids (docs/admin/ALERT-CATALOGUE.md).
const (
	OnlineSlow     = "AL-BOOT-1"
	Stall          = "AL-BOOT-2"
	SlowStorage    = "AL-BOOT-3"
	StackFailed    = "AL-BOOT-4"
	Unclean        = "AL-BOOT-5"
	PreNetworkd    = "AL-BOOT-6"
	BootReadable   = "AL-BOOT-7"
	subjectForBoot = "boot"
)

// IDs are every boot alert id, in order (dmz_boot_finding has a sample for each).
var IDs = []string{OnlineSlow, Stall, SlowStorage, StackFailed, Unclean, PreNetworkd, BootReadable}

var (
	stack        = regexp.MustCompile(`^(dmz|dmzd|keepalived|conntrackd|kea-|dnsdist|kresd|knot-resolver|chronyd|bird|nftables|systemd-networkd)`)
	timeoutStart = regexp.MustCompile(`(start|start-pre|start-post) operation timed out|Job .* timed out`)
	finishedPart = regexp.MustCompile(`((?:[\d.]+(?:min|ms|us|s|h)\s*)+)\((firmware|loader|kernel|initrd|userspace)\)`)
	finishedTot  = regexp.MustCompile(`=\s*((?:[\d.]+(?:min|ms|us|s|h)\s*)+)`)
	durPart      = regexp.MustCompile(`([\d.]+)\s*(min|ms|us|s|h)`)
	// the kernel saw the machine stall (kernel lines only)
	stallRe = regexp.MustCompile(`clocksource: .*[Ww]atchdog.*(timed out|unstable)|clocksource: timekeeping watchdog|rcu: INFO: rcu_\w+ (self-)?detected stall|` +
		`rcu_\w+ self-detected stall|BUG: soft lockup|hard LOCKUP|INFO: task .* blocked for more than \d+ seconds`)
	// an unclean shutdown, as the kernel sees it
	uncleanKernel = regexp.MustCompile(`EXT4-fs error|EXT4-fs .*recovery complete|XFS .*Starting recovery|BTRFS .*(error|corrupt)`)
	// FAT's dirty flag: on the boot loader's partition it follows every clean reboot (runs 981, 983), so there it is a note (Q-ALERT-3); on any other
	// FAT mount it is a sign of an unclean shutdown
	fatDirty        = regexp.MustCompile(`FAT-fs \(([^)]+)\).*not properly unmounted`)
	uncleanJournald = regexp.MustCompile(`corrupted or uncleanly shut down`)
	uncleanKea      = regexp.MustCompile(`DHCPSRV_MEMFILE_LEASE_FILE_LOAD_FAILED|DHCPSRV_MEMFILE_LFC_.*FAIL`)
	flushRe         = regexp.MustCompile(`Time spent on flushing to \S+ is (.+?) for (\d+) entries`)
	readableRe      = regexp.MustCompile(`world accessible, which is a security hole`)
	vrrpState       = regexp.MustCompile(`Entering (MASTER|BACKUP|FAULT) STATE`)
	priority0       = regexp.MustCompile(`sent 0 priority`)
	stopSeen        = regexp.MustCompile(`Stopping|Stopped|Deactivated|removing VIPs|VRRP state: STOP`)
)

// Entry is one journal record, as `journalctl -o json` prints it (the fields the check reads).
type Entry struct {
	Message   string
	MessageID string
	Unit      string
	Transport string
	Ident     string
	Mono      float64 // seconds since boot
}

// Entries parses `journalctl -o json` text: one object per line; a line that does not parse is skipped, and a field that is not a string (journald prints
// non-UTF-8 text as an array of bytes) is left empty.
func Entries(text string) []Entry {
	var out []Entry
	for _, ln := range strings.Split(text, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(ln), &raw) != nil {
			continue
		}
		str := func(k string) string {
			var s string
			_ = json.Unmarshal(raw[k], &s)
			return s
		}
		e := Entry{Message: str("MESSAGE"), MessageID: str("MESSAGE_ID"), Unit: str("UNIT"), Transport: str("_TRANSPORT"), Ident: str("SYSLOG_IDENTIFIER")}
		if us, err := strconv.ParseInt(str("__MONOTONIC_TIMESTAMP"), 10, 64); err == nil {
			e.Mono = float64(us) / 1e6
		}
		out = append(out, e)
	}
	return out
}

// Seconds converts systemd's duration text ("1min 2.345s", "21.183s", "850ms") to seconds.
func Seconds(text string) float64 {
	total := 0.0
	for _, m := range durPart.FindAllStringSubmatch(text, -1) {
		v, _ := strconv.ParseFloat(m[1], 64)
		total += v * map[string]float64{"h": 3600, "min": 60, "s": 1, "ms": 1e-3, "us": 1e-6}[m[2]]
	}
	return total
}

// Span is one unit's start: from its "starting" record to its "started" or "failed" record. A target, which is only "reached", has Begin == End.
type Span struct {
	Begin, End float64
	Done       bool // false while it never finished
	Failed     bool
}

// UnitTime is a unit and how long it took.
type UnitTime struct {
	Unit    string  `json:"unit"`
	Seconds float64 `json:"seconds"`
}

// Finding is one boot alert that holds for this boot.
type Finding struct {
	ID       string `json:"id"`
	Subject  string `json:"subject"`
	Severity string `json:"severity"` // critical | warning | info
	Text     string `json:"text"`     // what the boot showed
	Do       string `json:"do"`       // what to do about it
}

// Report is what the check saw in one boot. A stage that the journal does not show is absent from Stages.
type Report struct {
	Finished bool               `json:"finished"` // systemd's "Startup finished" record is there
	Virt     string             `json:"virt"`     // systemd-detect-virt: "none" on metal
	Stages   map[string]float64 `json:"stages"`   // kernel (with the initrd), userspace, total, online (since userspace), pre_networkd, online_after_networkd
	PreSlow  []UnitTime         `json:"pre_networkd_slowest,omitempty"`
	Findings []Finding          `json:"findings"`
	Notes    []string           `json:"notes,omitempty"`
	units    map[string]Span
}

// Input is everything the check reads from one node.
type Input struct {
	Boot       []Entry  // the current boot: the manager's records, the kernel's lines, journald's and Kea's
	Virt       string   // systemd-detect-virt's answer ("none" on metal; "" when unknown)
	Keepalived string   // keepalived's lines of the previous boot (-o cat); "" when there is no previous boot
	BootParts  []string // the kernel names of the boot loader's partitions (ESP, XBOOTLDR, or FAT on /boot, /efi, /boot/efi), e.g. "sda1" (Q-ALERT-3)
}

func spans(es []Entry) map[string]Span {
	out := map[string]Span{}
	for _, e := range es {
		if e.Unit == "" {
			continue
		}
		s, seen := out[e.Unit]
		switch {
		case e.MessageID == msgStarting && !seen:
			out[e.Unit] = Span{Begin: e.Mono}
		case (e.MessageID == msgStarted || e.MessageID == msgFailed) && seen && !s.Done:
			s.End, s.Done, s.Failed = e.Mono, true, e.MessageID == msgFailed
			out[e.Unit] = s
		case e.MessageID == msgStarted && !seen: // a target or a unit without a begin record
			out[e.Unit] = Span{Begin: e.Mono, End: e.Mono, Done: true}
		}
	}
	return out
}

// Analyse reads one boot and returns the report with its findings.
func Analyse(in Input) *Report {
	r := &Report{Virt: in.Virt, Stages: map[string]float64{}, Findings: []Finding{}}
	var manager []Entry
	failed := map[string]float64{} // unit -> when
	timeouts := map[string]Entry{}
	kernel := 0.0
	for _, e := range in.Boot {
		if e.MessageID != "" {
			manager = append(manager, e)
		}
		switch e.MessageID {
		case msgFinished:
			parts := map[string]float64{}
			for _, m := range finishedPart.FindAllStringSubmatch(e.Message, -1) {
				parts[m[2]] = Seconds(m[1])
			}
			if k, ok := parts["kernel"]; ok {
				kernel = k + parts["initrd"] // userspace begins after the kernel and the initrd
				r.Stages["kernel"] = kernel
			}
			if u, ok := parts["userspace"]; ok {
				r.Stages["userspace"] = u
			}
			if m := finishedTot.FindStringSubmatch(e.Message); m != nil {
				r.Stages["total"] = Seconds(m[1])
			}
			r.Finished = true
		case msgFailed:
			if _, seen := failed[e.Unit]; e.Unit != "" && !seen {
				failed[e.Unit] = e.Mono
			}
		}
		if _, seen := timeouts[e.Unit]; e.Unit != "" && !seen && timeoutStart.MatchString(e.Message) && stack.MatchString(e.Unit) {
			timeouts[e.Unit] = e
		}
	}
	r.units = spans(manager)
	if tot, ok := r.Stages["total"]; ok { // the boot only: a unit started hours later (a timer, a restart) is not part of the startup
		for u, s := range r.units {
			if s.Begin > tot+BootTail {
				delete(r.units, u)
			}
		}
		for u, t := range failed {
			if t > tot+BootTail {
				delete(failed, u)
			}
		}
		for u, e := range timeouts {
			if e.Mono > tot+BootTail {
				delete(timeouts, u)
			}
		}
	}
	on, hasOn := r.units["network-online.target"]
	if hasOn && on.Done {
		r.Stages["online"] = on.End - kernel
	}
	if nd, ok := r.units[networkd]; ok {
		r.Stages["pre_networkd"] = nd.Begin - kernel
		if hasOn && on.Done {
			r.Stages["online_after_networkd"] = on.End - nd.Begin
		}
		for u, s := range r.units {
			if s.Done && s.End <= nd.Begin && s.End > s.Begin {
				r.PreSlow = append(r.PreSlow, UnitTime{Unit: u, Seconds: s.End - s.Begin})
			}
		}
		sort.Slice(r.PreSlow, func(i, j int) bool {
			if r.PreSlow[i].Seconds != r.PreSlow[j].Seconds {
				return r.PreSlow[i].Seconds > r.PreSlow[j].Seconds
			}
			return r.PreSlow[i].Unit < r.PreSlow[j].Unit
		})
		if len(r.PreSlow) > 5 {
			r.PreSlow = r.PreSlow[:5]
		}
	}
	r.judge(in, failed, timeouts)
	return r
}

func (r *Report) add(id, subject, sev, text, do string) {
	r.Findings = append(r.Findings, Finding{ID: id, Subject: subject, Severity: sev, Text: text, Do: do})
}

func (r *Report) underVM() bool { return r.Virt != "" && r.Virt != "none" }

func (r *Report) judge(in Input, failed map[string]float64, timeouts map[string]Entry) {
	// AL-BOOT-1: dmzd's own path, from networkd's start (a boot without a networkd record is measured from userspace)
	if v, ok := r.Stages["online_after_networkd"]; ok && v > OnlineLimit {
		r.add(OnlineSlow, subjectForBoot, "warning", fmt.Sprintf("network-online was reached %.1f s after systemd-networkd started (limit %.0f s)", v, OnlineLimit),
			"run dmzctl doctor; networkctl shows a link that is not configured; journalctl -b -u systemd-networkd-wait-online")
	} else if _, nd := r.Stages["pre_networkd"]; !nd {
		if v, ok := r.Stages["online"]; ok && v > OnlineLimit {
			r.add(OnlineSlow, subjectForBoot, "warning", fmt.Sprintf("network-online was reached %.1f s after userspace began (no networkd start record; limit %.0f s)", v, OnlineLimit),
				"run dmzctl doctor; networkctl shows a link that is not configured; journalctl -b -u systemd-networkd-wait-online")
		}
	}
	// AL-BOOT-2 and AL-BOOT-3 and AL-BOOT-5 read single lines
	var stalls, unclean, readable []string
	fatBoot := ""
	flushS, flushN := 0.0, 0
	for _, e := range in.Boot {
		switch {
		case e.Transport == "kernel" && stallRe.MatchString(e.Message):
			stalls = append(stalls, fmt.Sprintf("%.1f s: %s", e.Mono, e.Message))
		case e.Transport == "kernel" && fatDirty.MatchString(e.Message):
			if dev := fatDirty.FindStringSubmatch(e.Message)[1]; contains(in.BootParts, dev) {
				fatBoot = dev
			} else {
				unclean = append(unclean, e.Message)
			}
		case e.Transport == "kernel" && uncleanKernel.MatchString(e.Message),
			e.Ident == "systemd-journald" && uncleanJournald.MatchString(e.Message),
			strings.HasPrefix(e.Ident, "kea-") && uncleanKea.MatchString(e.Message):
			unclean = append(unclean, e.Message)
		case e.Ident == "systemd-journald" && flushRe.MatchString(e.Message):
			m := flushRe.FindStringSubmatch(e.Message)
			flushS = Seconds(m[1])
			flushN, _ = strconv.Atoi(m[2])
		case readableRe.MatchString(e.Message):
			readable = append(readable, e.Message)
		}
	}
	if len(stalls) > 0 {
		do := "on metal: the firmware, the power supply and the disk"
		if r.underVM() {
			do = "the hypervisor host was short of CPU or storage (" + r.Virt + "): check its load and disk latency during a reboot (the host checklist in the install guide)"
		}
		r.add(Stall, subjectForBoot, "warning", fmt.Sprintf("the kernel saw the machine stall %d time(s): %s", len(stalls), first(stalls, 2)), do)
	}
	var slow []string
	if flushN > 0 && flushS >= FlushMinSeconds && flushS*1000/float64(flushN) > FlushPerThousand {
		slow = append(slow, fmt.Sprintf("journald took %.1f s to flush %d entries", flushS, flushN))
	}
	for _, u := range sortedUnits(r.units) {
		s := r.units[u]
		if s.Done && s.End-s.Begin > MountLimit && (strings.HasSuffix(u, ".mount") || strings.HasPrefix(u, "systemd-fsck")) {
			slow = append(slow, fmt.Sprintf("%s took %.1f s", u, s.End-s.Begin))
		}
	}
	if len(slow) > 0 {
		do := "the disk: its health (smartctl -a) and its errors (dmesg)"
		if r.underVM() {
			do = "the VM's disk: its cache mode, IO thread and the backing store on the hypervisor host (the host checklist in the install guide)"
		}
		r.add(SlowStorage, subjectForBoot, "warning", "slow storage at boot: "+strings.Join(slow, "; "), do)
	}
	// AL-BOOT-4: one alert per unit of the dmzd stack that failed or timed out
	bad := map[string]string{}
	for u := range failed {
		if stack.MatchString(u) {
			bad[u] = u + " failed during startup"
		}
	}
	for u, e := range timeouts {
		bad[u] = u + ": " + e.Message
	}
	for _, u := range sortedKeys(bad) {
		r.add(StackFailed, u, "critical", bad[u], "journalctl -b -u "+u+"; dmzctl doctor")
	}
	// AL-BOOT-5: the previous shutdown was unclean
	if was, sent := masterAtShutdown(in.Keepalived); was && !sent && stopLogged(in.Keepalived) {
		unclean = append(unclean, "keepalived was VRRP MASTER at shutdown and did not send priority 0: the peer waited for its master-down timer")
	}
	if len(unclean) > 0 {
		r.add(Unclean, subjectForBoot, "warning", "the previous shutdown was not clean: "+first(unclean, 3),
			"the power and the shutdown path (a hard reset, a power cut, a hypervisor stop); on an HA pair, the peer's takeover time")
	}
	// AL-BOOT-6 with the known notes; the boot partition's FAT flag is one (Q-ALERT-3)
	for _, u := range r.PreSlow {
		if n := note(u.Unit); n != "" {
			r.Notes = append(r.Notes, fmt.Sprintf("%s (%.1f s): %s", u.Unit, u.Seconds, n))
		}
	}
	if fatBoot != "" {
		r.Notes = append(r.Notes, "the boot partition ("+fatBoot+") says it was not properly unmounted: expected after a clean reboot, not an unclean shutdown (fsck.fat -n /dev/"+fatBoot+" checks it)")
	}
	if v, ok := r.Stages["pre_networkd"]; ok && v > PreNetworkdLimit {
		var names []string
		for _, u := range r.PreSlow {
			names = append(names, fmt.Sprintf("%s %.1f s", u.Unit, u.Seconds))
		}
		text := fmt.Sprintf("systemd-networkd started %.1f s into userspace (over %.0f s); the slowest units before it: %s", v, PreNetworkdLimit, strings.Join(names, ", "))
		if len(r.Notes) > 0 {
			text += "; known: " + strings.Join(r.Notes, "; ")
		}
		r.add(PreNetworkd, subjectForBoot, "info", text, "the units named; a stall or slow storage (AL-BOOT-2, AL-BOOT-3) explains a long wait across many units")
	}
	// AL-BOOT-7
	if len(readable) > 0 {
		r.add(BootReadable, subjectForBoot, "info", first(readable, 2), "mount /boot with fmask=0077,dmask=0077 (its fstab line), then reboot or remount")
	}
}

// note is what is known about a unit that is often slow before networkd: a note in doctor and in AL-BOOT-6's text, never an alert of its own.
func note(unit string) string {
	switch unit {
	case "ldconfig.service", "systemd-update-done.service":
		return "the first boot after a package change rebuilds caches; expected after an upgrade"
	case "systemd-nsresourced.service":
		return "systemd's namespace resource daemon; its start cost is named here, it is not a fault"
	case "systemd-journal-flush.service":
		return "journald moving the boot's log to disk: slow when the disk is slow"
	}
	return ""
}

func masterAtShutdown(text string) (master, sent bool) {
	last := ""
	for _, ln := range strings.Split(text, "\n") {
		if m := vrrpState.FindStringSubmatch(ln); m != nil {
			last, sent = m[1], false
		} else if priority0.MatchString(ln) {
			sent = true
		}
	}
	return last == "MASTER", sent
}

// stopLogged: did the previous boot's journal keep keepalived's stop at all, after its last VRRP state? Its last lines before a reboot do not always reach the
// disk (rig run 948); without one, the priority 0 check cannot judge.
func stopLogged(text string) bool {
	seen := false
	for _, ln := range strings.Split(text, "\n") {
		if vrrpState.MatchString(ln) {
			seen = false
		} else if stopSeen.MatchString(ln) || priority0.MatchString(ln) {
			seen = true
		}
	}
	return seen
}

func first(xs []string, n int) string {
	if len(xs) > n {
		return strings.Join(xs[:n], "; ") + fmt.Sprintf(" (and %d more)", len(xs)-n)
	}
	return strings.Join(xs, "; ")
}

func sortedUnits(m map[string]Span) []string {
	out := make([]string, 0, len(m))
	for u := range m {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for u := range m {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// Conds are the report's findings as alert conditions: problems with no hold, which the rule returns for as long as the boot lasts, so each stays firing
// until the next boot (an acknowledgement stops the push, R-ALERT-4).
func (r *Report) Conds() []alerts.Cond {
	if r == nil {
		return nil
	}
	var out []alerts.Cond
	for _, f := range r.Findings {
		out = append(out, alerts.Cond{ID: f.ID, Subject: f.Subject, Class: alerts.Problem, Severity: f.Severity, Req: "R-ALERT-9", Reason: f.Text + "; do: " + f.Do})
	}
	return out
}

// Fired reports whether the report has a finding with this id.
func (r *Report) Fired(id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

// Scan reads the current boot of this node through run and analyses it. bootTime bounds the journal read to the boot's first 15 minutes (a zero time reads
// the whole boot): the check runs once per boot, and a daemon restarted days later still judges only the startup.
func Scan(ctx context.Context, run apply.Runner, bootTime time.Time) *Report {
	argv := []string{"journalctl", "-b", "0", "-o", "json", "--no-pager", "--output-fields=MESSAGE,MESSAGE_ID,UNIT,_TRANSPORT,SYSLOG_IDENTIFIER"}
	if !bootTime.IsZero() {
		argv = append(argv, "--until", "@"+strconv.FormatInt(bootTime.Add(15*time.Minute).Unix(), 10))
	}
	in := Input{Boot: Entries(run.Run(ctx, apply.Cmd{Argv: argv}).Stdout)}
	in.Virt = strings.TrimSpace(run.Run(ctx, apply.Cmd{Argv: []string{"systemd-detect-virt"}}).Stdout) // exits 1 with "none" on metal
	if k := run.Run(ctx, apply.Cmd{Argv: []string{"journalctl", "-b", "-1", "-u", "keepalived", "-o", "cat", "--no-pager", "-q"}}); k.OK() {
		in.Keepalived = k.Stdout
	}
	in.BootParts = BootParts(run.Run(ctx, apply.Cmd{Argv: []string{"lsblk", "-J", "-o", "NAME,PARTTYPE,FSTYPE,MOUNTPOINT"}}).Stdout)
	return Analyse(in)
}

// The partition types of the boot loader's partitions: the EFI system partition and the extended boot loader partition (XBOOTLDR).
var bootPartTypes = map[string]bool{"c12a7328-f81f-11d2-ba4b-00a0c93ec93b": true, "bc13c2ff-59e6-4262-a352-b275fd6f7172": true}

// BootParts reads `lsblk -J -o NAME,PARTTYPE,FSTYPE,MOUNTPOINT` and returns the kernel names of the boot loader's partitions: by partition type, or a FAT
// filesystem mounted on /boot, /efi or /boot/efi (Q-ALERT-3).
func BootParts(text string) []string {
	type dev struct {
		Name       string `json:"name"`
		PartType   string `json:"parttype"`
		FSType     string `json:"fstype"`
		MountPoint string `json:"mountpoint"`
		Children   []dev  `json:"children"`
	}
	var doc struct {
		Devices []dev `json:"blockdevices"`
	}
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil
	}
	var out []string
	var walk func([]dev)
	walk = func(ds []dev) {
		for _, d := range ds {
			mp := map[string]bool{"/boot": true, "/efi": true, "/boot/efi": true}[d.MountPoint]
			if bootPartTypes[strings.ToLower(d.PartType)] || (d.FSType == "vfat" && mp) {
				out = append(out, d.Name)
			}
			walk(d.Children)
		}
	}
	walk(doc.Devices)
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Starting reports whether systemd still says the boot is starting (`systemctl is-system-running`, which exits non-zero when degraded: the text decides).
func Starting(ctx context.Context, run apply.Runner) bool {
	out := strings.TrimSpace(run.Run(ctx, apply.Cmd{Argv: []string{"systemctl", "is-system-running"}}).Stdout)
	return out == "starting" || out == "initializing"
}
