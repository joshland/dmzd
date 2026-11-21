// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The activity log and the step state of dmzd-webbs (R-WEB-41, R-WEB-42): what the operator did, in ~/.dmzd of the operating user, so that a crash or a
// lost session can be picked up at the step it stopped at. Only paths, step names, counts, exit codes and short fingerprints are written, never a secret,
// a code or a file's content.

const (
	activityMax = 1 << 20 // the log is rotated to webbs.log.1 above this size
	valueMax    = 300
)

// Activity is the log and the state of one run. A nil *Activity logs nothing, so callers need no checks.
type Activity struct {
	mu      sync.Mutex
	dir     string
	run     string
	secrets []string
	flow    string                                     // the last completed step of the enforced flow (R-WEB-55)
	walk    map[string]string                          // the walk's answers
	cur     StepState                                  // what the state file holds, for the flow fields to be written beside it
	sink    func(time.Time, string, map[string]string) // the console's line for each event (R-WEB-53)
	now     func() time.Time
	// Prev is the state the previous run left, read when the log was opened.
	Prev *StepState
}

// StepState is the last completed step, written atomically to ~/.dmzd/webbs.state (R-WEB-42).
type StepState struct {
	Step  string `json:"step"`
	Path  string `json:"path,omitempty"`
	Time  string `json:"time"`
	Run   string `json:"run"`
	Ended bool   `json:"ended"` // the run reached its end (a clean return), whatever step it was at
	// Flow is the last completed step of the enforced flow by its name: device, import, walk or review (R-WEB-55); Walk the answers of the walk by area.
	Flow string            `json:"flow,omitempty"`
	Walk map[string]string `json:"walk,omitempty"`
}

// The steps, in the order a run goes through them. The confirmation of a takeover happens outside webbs (sudo dmzctl host confirm): there is no step for it.
const (
	StepStarted          = "started"
	StepImported         = "imported"
	StepConverted        = "converted"
	StepDraftSaved       = "draft-saved"
	StepPeerSaved        = "peer-saved"
	StepInstalled        = "installed"
	StepTakeoverRun      = "takeover-run"
	StepTerraformWritten = "terraform-written" // R-WEB-62: the plan folder was written
	activityLogName      = "webbs.log"
	activityDirName      = ".dmzd"
	activityStateRel     = "webbs.state"
)

// ResolveHome is the home folder of the operating user: the process's own, or, for root under sudo, SUDO_USER's, so that nothing is written into /root.
func ResolveHome(euid int, getenv func(string) string, lookup func(string) (*user.User, error), userHome func() (string, error)) (string, error) {
	if euid == 0 {
		su := getenv("SUDO_USER")
		if su == "" || su == "root" {
			return "", errors.New("running as root without SUDO_USER: no operating user whose home to use")
		}
		u, err := lookup(su)
		if err != nil {
			return "", fmt.Errorf("SUDO_USER %q: %w", su, err)
		}
		if u.HomeDir == "" {
			return "", fmt.Errorf("SUDO_USER %q has no home folder", su)
		}
		return u.HomeDir, nil
	}
	h, err := userHome()
	if err != nil {
		return "", err
	}
	if h == "" {
		return "", errors.New("no home folder")
	}
	return h, nil
}

// SystemHome is ResolveHome for this process.
func SystemHome() (string, error) {
	return ResolveHome(os.Geteuid(), os.Getenv, user.Lookup, os.UserHomeDir)
}

// ActivityDir is the folder of the log and the state under a home folder.
func ActivityDir(home string) string { return filepath.Join(home, activityDirName) }

// OpenActivity makes ~/.dmzd (mode 0700) and reads the previous state. It writes nothing yet.
func OpenActivity(home string) (*Activity, error) {
	dir := ActivityDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	a := &Activity{dir: dir, run: randHex(3), now: time.Now}
	if b, err := os.ReadFile(filepath.Join(dir, activityStateRel)); err == nil {
		var st StepState
		if json.Unmarshal(b, &st) == nil && st.Step != "" {
			a.Prev = &st
		}
	}
	return a, nil
}

// SetSink attaches a function that is called with every event after it is logged (R-WEB-53: the console prints one line for what the page does). The fields have
// the registered secrets removed.
func (a *Activity) SetSink(f func(time.Time, string, map[string]string)) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.sink = f
	a.mu.Unlock()
}

// Flow is the last completed step of the enforced flow by name, empty before the first.
func (a *Activity) Flow() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.flow
}

// ReadState reads the state file under home (R-WEB-42); ok is false when there is none.
func ReadState(home string) (StepState, bool) {
	var st StepState
	b, err := os.ReadFile(filepath.Join(ActivityDir(home), activityStateRel))
	if err != nil || json.Unmarshal(b, &st) != nil {
		return StepState{}, false
	}
	return st, true
}

// Run is the short id of this start, the second field of every log line.
func (a *Activity) Run() string {
	if a == nil {
		return ""
	}
	return a.run
}

// Redact registers values (the login code, the pairing code) that are replaced by [redacted] in anything logged, as a second line of defence: no field is
// meant to carry them.
func (a *Activity) Redact(secrets ...string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range secrets {
		if len(s) >= 4 {
			a.secrets = append(a.secrets, s)
		}
	}
}

// ShortFP is a fingerprint cut to 12 hex digits, the longest form that is logged.
func ShortFP(fp string) string {
	fp = strings.NewReplacer(":", "", " ", "").Replace(strings.ToLower(fp))
	if len(fp) > 12 {
		fp = fp[:12]
	}
	return fp
}

func (a *Activity) clean(v string) string {
	for _, s := range a.secrets {
		v = strings.ReplaceAll(v, s, "[redacted]")
	}
	if len(v) > valueMax {
		v = v[:valueMax] + "..."
	}
	if v == "" || strings.ContainsAny(v, " \t\r\n\"=") {
		return strconv.Quote(v)
	}
	return v
}

// Event appends one line: time, run id, event, key=value fields (kv is key, value, key, value ...). Failures to write are ignored: the log never stops the run.
func (a *Activity) Event(event string, kv ...string) {
	if a == nil {
		return
	}
	var sink func(time.Time, string, map[string]string)
	var when time.Time
	var fields map[string]string
	defer func() { // R-WEB-53: the console sink gets the event once the lock is released
		if sink != nil {
			sink(when, event, fields)
		}
	}()
	a.mu.Lock()
	defer a.mu.Unlock()
	sink, when, fields = a.sink, a.now(), map[string]string{}
	var b strings.Builder
	b.WriteString(a.now().Format(time.RFC3339))
	b.WriteString(" " + a.run + " " + event)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString(" " + kv[i] + "=" + a.clean(kv[i+1]))
		fields[kv[i]] = strings.Trim(a.clean(kv[i+1]), `"`)
	}
	b.WriteString("\n")
	path := filepath.Join(a.dir, activityLogName)
	if st, err := os.Stat(path); err == nil && st.Size() > activityMax {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(b.String())
	_ = f.Close()
}

// Err logs an error with where it happened; the text of err is cut and has the registered secrets removed.
func (a *Activity) Err(where string, err error) {
	if a == nil || err == nil {
		return
	}
	a.Event("error", "where", where, "error", err.Error())
}

// Step records the last completed step (path may be empty) in the state file, written atomically, and logs it.
func (a *Activity) Step(step, path string) {
	if a == nil {
		return
	}
	a.writeState(StepState{Step: step, Path: path, Time: a.now().Format(time.RFC3339), Run: a.run})
	a.Event("step", "step", step, "path", path)
}

// Override logs that the admin forced a refusing check (R-WEB-51): the name of the override and the addresses it covers, never any content. on is false when it is withdrawn.
func (a *Activity) Override(name, addrs string, on bool) {
	if a == nil {
		return
	}
	state := "on"
	if !on {
		state = "off"
	}
	a.Event("override", "name", name, "addr", addrs, "state", state)
}

// FlowStep records the completed step of the enforced flow by its name and the walk's answers (R-WEB-55), beside the last event the state file already holds.
func (a *Activity) FlowStep(step Step, walk map[string]string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.flow, a.walk = string(step), walk
	a.mu.Unlock()
	a.rewriteState()
	a.Event("flow-step", "step", string(step))
}

// FlowAnswers records the walk's answers without a new completed step.
func (a *Activity) FlowAnswers(walk map[string]string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.walk = walk
	a.mu.Unlock()
	a.rewriteState()
}

func (a *Activity) rewriteState() {
	a.mu.Lock()
	st := a.cur
	if st.Step == "" {
		st = StepState{Step: StepStarted, Time: a.now().Format(time.RFC3339), Run: a.run}
	}
	a.mu.Unlock()
	a.writeState(st)
}

// End marks the run as having reached its end (a clean return, with the exit code), keeping its last step.
func (a *Activity) End(code int) {
	if a == nil {
		return
	}
	a.mu.Lock()
	st := StepState{Step: StepStarted, Time: a.now().Format(time.RFC3339), Run: a.run}
	if b, err := os.ReadFile(filepath.Join(a.dir, activityStateRel)); err == nil {
		var cur StepState
		if json.Unmarshal(b, &cur) == nil && cur.Run == a.run {
			st = cur
		}
	}
	a.mu.Unlock()
	st.Ended = true
	a.writeState(st)
	a.Event("end", "code", strconv.Itoa(code))
}

func (a *Activity) writeState(st StepState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st.Flow, st.Walk = a.flow, a.walk
	a.cur = st
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(a.dir, ".webbs.state.tmp-*")
	if err != nil {
		return
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return
	}
	if tmp.Close() != nil {
		return
	}
	_ = os.Rename(tmp.Name(), filepath.Join(a.dir, activityStateRel))
}

// LastTime is the one line printed at start when the previous run did not reach its end, or left a takeover that nobody confirmed from webbs; empty when there
// is nothing to say. It says what to do for the step the run stopped at (R-WEB-42).
func (a *Activity) LastTime() string {
	if a == nil || a.Prev == nil {
		return ""
	}
	st := a.Prev
	p := st.Path
	switch st.Step {
	case StepTakeoverRun:
		return fmt.Sprintf("last time: installed %s, the takeover was started but not confirmed: sudo dmzctl host confirm (if the machine is reachable), else wait for the rollback", p)
	}
	if st.Ended {
		return ""
	}
	if st.Flow != "" && st.Step != StepDraftSaved && st.Step != StepPeerSaved && st.Step != StepInstalled {
		return flowLastTime(st)
	}
	switch st.Step {
	case StepStarted:
		return "last time: the run ended before anything was done: start with the form or the import again"
	case StepImported, StepConverted:
		return "last time: an import was converted and opened in the editor but not saved: import it again"
	case StepDraftSaved:
		return fmt.Sprintf("last time: the draft was saved at %s but not installed: sudo dmzd-webbs install %s (add --replace when /etc/dmz/gateway.yml exists)", p, p)
	case StepPeerSaved:
		return fmt.Sprintf("last time: the paired node saved its file (%s) but this node's draft was not saved: pair again and save again (the saves are repeatable)", p)
	case StepTerraformWritten:
		return fmt.Sprintf("last time: a Terraform plan was written to %s: follow its README.md (terraform init, plan, apply)", p)
	case StepInstalled:
		return fmt.Sprintf("last time: installed %s, the takeover was not started: sudo dmzctl bootstrap", p)
	}
	return fmt.Sprintf("last time: the run stopped after step %s: see dmzd-webbs log", st.Step)
}

// TailLog returns the last n lines of the log under home (fewer when it is shorter); a missing log is an error that says so.
func TailLog(home string, n int) ([]string, error) {
	f, err := os.Open(filepath.Join(ActivityDir(home), activityLogName))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if n < 1 {
		n = 50
	}
	var ring []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ring = append(ring, sc.Text())
		if len(ring) > n {
			ring = ring[1:]
		}
	}
	return ring, sc.Err()
}

// flowLastTime is the `last time:` line for the step of the enforced flow the previous run completed last, and the one thing to do (R-WEB-55). The editor's
// text is in memory only (R-WEB-45), so from the import on the conversion has to be repeated; the walk's answers are shown beside the areas, not applied.
func flowLastTime(st *StepState) string {
	kept := ""
	if n := len(st.Walk); n > 0 {
		kept = fmt.Sprintf(" The %d answer(s) of the walk are shown beside the areas.", n)
	}
	switch Step(st.Flow) {
	case StepDevice:
		return "last time: step 1 (device) was completed and nothing was saved: start again with step 1, then go on with step 2, the import (or skip steps 2 and 3 when there is no export)"
	case StepImport:
		return "last time: step 2 (import) was completed, but the converted file was held in memory only and is gone: convert the export again in step 2, then walk it in step 3." + kept
	case StepWalk:
		return "last time: step 3 (walk) was completed, but the converted file and your changes were held in memory only and are gone: repeat step 1 and the conversion of step 2, then answer the walk again." + kept
	case StepReview:
		return "last time: step 4 (review) was completed: if the draft was saved, install it with sudo dmzd-webbs install FILE; if not, the file was in memory only and the conversion has to be repeated." + kept
	}
	return "last time: the run stopped at step " + st.Flow + ": see dmzd-webbs log"
}

var reportCounts = regexp.MustCompile(`(\d+) to review, (\d+) not migrated, (\d+) mapped`)

// ReportCounts reads the counts from the header of a migration report (`N to review, N not migrated, N mapped.`); ok is false when there is none.
func ReportCounts(report string) (mapped, review, unmapped string, ok bool) {
	m := reportCounts.FindStringSubmatch(report)
	if m == nil {
		return "", "", "", false
	}
	return m[3], m[1], m[2], true
}
