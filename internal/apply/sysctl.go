// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

// Q-CFG-4 step 6: apply semantics of the v2 `sysctl` section. `sysctl --system` never undoes a key, so the engine compares the
// previous /etc/sysctl.d/90-dmz.conf (the file on disk before this apply installs the new one: the smallest record of what a previous
// apply wrote) with the new one and writes back what left it.

const (
	sysctlFile     = "/etc/sysctl.d/90-dmz.conf"
	sysctlMarker   = "(Q-CFG-4)"
	sysctlDangHead = "# dangerous overrides (Q-CFG-4)"
	// sysctlRecordFile keeps the kernel value of each dangerous key from before the first override. It is not part of the apply snapshot,
	// so a rollback of the config never rolls it back (Q-APPLY-2: state outside the plan, like keys).
	sysctlRecordFile = StateDir + "/sysctl-dangerous.json"
)

// sysctlLines are the settings of a rendered 90-dmz.conf: the body and the dangerous block (which comes last).
type sysctlLines struct {
	body, dang map[string]string
}

func parseSysctlFile(content string) sysctlLines {
	out := sysctlLines{body: map[string]string{}, dang: map[string]string{}}
	inDang := false
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, sysctlDangHead) {
			inDang = true
			continue
		}
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, " = ")
		if !ok {
			continue
		}
		k = strings.TrimPrefix(k, "-")
		if inDang {
			out.dang[k] = v
		} else {
			out.body[k] = v
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sysctlRestorable reports whether the apply may write the catalogue default of a key that left the file: the tunable keys, and the
// tunable per-interface keys. Critical keys are fixed by requirements and never restored from the catalogue.
func sysctlRestorable(key string) (int64, bool) {
	e, _, ok := sysctl.Lookup(key)
	if !ok || e.Group == sysctl.Critical {
		return 0, false
	}
	return e.Default, true
}

func (e *Engine) readSysctlRecord() map[string]string {
	rec := map[string]string{}
	if b, err := e.FS.ReadFile(sysctlRecordFile); err == nil {
		_ = json.Unmarshal(b, &rec)
	}
	return rec
}

func (e *Engine) writeSysctlRecord(rec map[string]string) error {
	if len(rec) == 0 {
		if err := e.FS.Remove(sysctlRecordFile); err != nil && !notExist(err) {
			return err
		}
		return nil
	}
	if err := e.FS.MkdirMode(StateDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	return e.FS.WriteFile(sysctlRecordFile, append(b, '\n'), 0o600)
}

// sysctlPrepare runs before the network component installs 90-dmz.conf (so before `sysctl --system`). It records the kernel value of
// each dangerous key the first time it is written, and works out what has to be written back and what applies later.
func (e *Engine) sysctlPrepare(ctx context.Context) {
	e.sysctlRestore, e.sysctlLater = nil, nil
	if !e.services() {
		return
	}
	var old, new string
	if b, err := e.FS.ReadFile(sysctlFile); err == nil {
		old = string(b)
	}
	if f := e.in.Plan.File(sysctlFile); f != nil {
		new = f.Content
	}
	if !strings.Contains(old, sysctlMarker) && !strings.Contains(new, sysctlMarker) {
		return // a v1 file on both sides: nothing of the section to undo (the apply is as it was)
	}
	o, n := parseSysctlFile(old), parseSysctlFile(new)
	inNew := func(k string) bool { _, a := n.body[k]; _, b := n.dang[k]; return a || b }
	rec := e.readSysctlRecord()
	changed := false
	// 1: tunable keys a previous apply wrote and the new file no longer writes go back to the catalogue default.
	for _, k := range sortedKeys(o.body) {
		if inNew(k) {
			continue
		}
		if d, ok := sysctlRestorable(k); ok {
			e.sysctlRestore = append(e.sysctlRestore, fmt.Sprintf("%s=%d", k, d))
			e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("restore %s to its default %d (left the sysctl section, Q-CFG-4)", k, d))
		}
	}
	// 2: dangerous keys. Removed: write back the recorded kernel value (unless the new file writes the key anyway) and drop the record.
	for _, k := range sortedKeys(o.dang) {
		if _, still := n.dang[k]; still {
			continue
		}
		v, have := rec[k]
		switch {
		case inNew(k):
			e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("dangerous key %s left sysctl.dangerous: the file still writes it", k))
		case have:
			e.sysctlRestore = append(e.sysctlRestore, k+"="+v)
			e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("restore %s to %s, the kernel value recorded before the override (Q-CFG-4)", k, v))
		default:
			e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("dangerous key %s was removed but no kernel value was ever recorded: left as it is (Q-CFG-4)", k))
		}
		if have {
			delete(rec, k)
			changed = true
		}
	}
	// Recorded for a key that is back in the section as a non-dangerous key is stale as well: nothing to do, the record stays until removal.
	// 3: new dangerous keys: record the kernel value before sysctl --system writes the override.
	for _, k := range sortedKeys(n.dang) {
		if _, have := rec[k]; have {
			continue
		}
		if _, was := o.dang[k]; was {
			continue // written by an earlier apply that did not record it: the kernel value is the override now
		}
		if e.Opt.Check {
			e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("would record the kernel value of dangerous key %s before overriding it (Q-CFG-4)", k))
			continue
		}
		r := e.run(ctx, "sysctl", "-n", k)
		if !r.OK() {
			e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("dangerous key %s: the kernel has no such key, nothing recorded", k))
			continue
		}
		rec[k] = strings.TrimSpace(r.Stdout)
		changed = true
		e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("recorded %s = %s before the override (Q-CFG-4)", k, rec[k]))
	}
	if changed && !e.Opt.Check {
		if err := e.writeSysctlRecord(rec); err != nil {
			e.report.Sysctl = append(e.report.Sysctl, "cannot save the sysctl record: "+err.Error())
		}
	}
	// per-interface keys of interfaces that do not exist yet: applied once more after the links are up.
	missing := map[string]bool{}
	var later []string
	byDesign := 0
	for _, k := range sortedKeys(n.body) {
		if _, ifn, ok := sysctl.Lookup(k); ok && ifn != "" {
			if _, seen := missing[ifn]; !seen {
				missing[ifn] = !e.run(ctx, "ip", "link", "show", "dev", ifn).OK()
			}
			switch {
			case !missing[ifn]:
			case ifn == e.in.Extras.SharedWan:
				// R-APPLY-62 (report-83): the shared WAN link is absent by design on the standby. The apply never creates it, so neither the check nor
				// the apply predicts or writes its keys; the guard's wan.sh creates it at a pivot, and udev's systemd-sysctl applies 90-dmz.conf to it then
				byDesign++
			default:
				later = append(later, k+"="+n.body[k])
			}
		}
	}
	if byDesign > 0 {
		e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("the per-interface keys of %s (%d) are not written: the link is absent on this node, the peer holds the shared WAN; "+
			"they are set when the guard creates %s at a pivot (R-APPLY-62)", e.in.Extras.SharedWan, byDesign, e.in.Extras.SharedWan))
	}
	if len(later) > 0 {
		e.sysctlLater = later
		e.report.Sysctl = append(e.report.Sysctl, fmt.Sprintf("per-interface keys of interfaces that do not exist yet (%d) are applied again after the links are up (Q-CFG-4)", len(later)))
	}
}

// sysctlWrite is the one explicit `sysctl -e -w` step: -e ignores keys the kernel lacks (the leading - of the file).
func (e *Engine) sysctlWrite(ctx context.Context, what string, kv []string) {
	if len(kv) == 0 {
		return
	}
	if !e.live() {
		e.report.change("would write %s: %s", what, strings.Join(kv, " "))
		return
	}
	e.run(ctx, append([]string{"sysctl", "-e", "-w"}, kv...)...)
	e.report.change("wrote %s: %s", what, strings.Join(kv, " "))
}

// sysctlRestoreStep runs after the network component's `sysctl --system`.
func (e *Engine) sysctlRestoreStep(ctx context.Context) {
	e.sysctlWrite(ctx, "the restored kernel values", e.sysctlRestore)
	e.sysctlRestore = nil
}

// sysctlLaterStep runs once the links are up.
func (e *Engine) sysctlLaterStep(ctx context.Context) {
	// Only interfaces that exist now: a link the HA guard creates later (wan0 on a standby) has nothing to write, and the unchanged second apply must
	// report no change (run 100, L.apply.second).
	var kv []string
	exists := map[string]bool{}
	for _, k := range e.sysctlLater {
		_, ifn, _ := sysctl.Lookup(strings.SplitN(k, "=", 2)[0])
		ok, seen := exists[ifn]
		if !seen {
			ok = !e.live() || e.run(ctx, "ip", "link", "show", "dev", ifn).OK()
			exists[ifn] = ok
		}
		if ok && e.live() {
			// A link that came up between the two looks (wan0 on the active node of a shared-WAN pair, made by the guard) may already carry the values: writing them
			// again is no change, and the unchanged second apply must say so (F.M.C2, run 393).
			name, val, _ := strings.Cut(k, "=")
			if r := e.run(ctx, "sysctl", "-n", name); r.OK() && strings.TrimSpace(r.Stdout) == val {
				continue
			}
		}
		if ok {
			kv = append(kv, k)
		}
	}
	e.sysctlWrite(ctx, "the per-interface keys of the new links", kv)
	e.sysctlLater = nil
}
