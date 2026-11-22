// SPDX-License-Identifier: GPL-2.0-only

// Package journal is the operations journal (R-LOG-12, Q-LOG-3): when it is switched on, every run of a dmzd program and every external command it
// runs is one JSON line under /var/log/dmz/journal, so that a field unit's failure can be read afterwards. It is off by default. Writing it never
// fails an operation, and it never holds a secret: stdin is not recorded, the output of key-printing commands is not recorded, and the values of
// secret-named arguments are blanked.
package journal

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

const (
	// Marker switches the journal on (R-LOG-12). It lives in /etc/dmz so that it works before a gateway.yml exists.
	Marker = "/etc/dmz/journal.on"
	// Dir holds one file per UTC day, <YYYY-MM-DD>.jsonl.
	Dir = "/var/log/dmz/journal"
	// KeepDays is how many days of files are kept, today included.
	KeepDays = 30
	// tail is how much of a failed command's output is kept.
	tailErr = 2048
	tailOut = 1024
)

// Entry is one line of the journal.
type Entry struct {
	Time       time.Time `json:"time"`
	Op         string    `json:"op"`
	Kind       string    `json:"kind"` // start, exec, step, end
	Prog       string    `json:"prog"`
	PID        int       `json:"pid,omitempty"`
	PPID       int       `json:"ppid,omitempty"`
	UID        int       `json:"uid"`
	Version    string    `json:"version,omitempty"`
	SSH        bool      `json:"ssh,omitempty"`
	Argv       []string  `json:"argv,omitempty"`
	Shell      string    `json:"shell,omitempty"`
	StdinBytes int       `json:"stdin_bytes,omitempty"`
	Code       int       `json:"code"`
	Err        string    `json:"err,omitempty"`
	MS         int64     `json:"ms,omitempty"`
	Stdout     string    `json:"stdout,omitempty"`
	Stderr     string    `json:"stderr,omitempty"`
	Msg        string    `json:"msg,omitempty"`
}

type markerFile struct {
	Since time.Time `json:"since"`
	By    string    `json:"by"`
}

// State is what `dmzctl journal status` shows.
type State struct {
	On    bool
	Since time.Time
	By    string
}

func rp(root, p string) string {
	if r := strings.TrimRight(root, "/"); r != "" {
		return r + "/" + strings.TrimLeft(p, "/")
	}
	return p
}

// Enabled reports whether the journal records: $DMZ_JOURNAL (1/on/yes or 0/off/no) wins, else the marker file.
func Enabled(root string, env func(string) string) bool {
	if env != nil {
		switch strings.ToLower(strings.TrimSpace(env("DMZ_JOURNAL"))) {
		case "1", "on", "yes", "true":
			return true
		case "0", "off", "no", "false":
			return false
		}
	}
	_, err := os.Stat(rp(root, Marker))
	return err == nil
}

// SwitchOn writes the marker (mode 0600).
func SwitchOn(root string, now time.Time, by string) error {
	p := rp(root, Marker)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(markerFile{Since: now.UTC(), By: by})
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// SwitchOff removes the marker; switching off twice is not an error. The files already written stay.
func SwitchOff(root string) error {
	if err := os.Remove(rp(root, Marker)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Status reads the marker.
func Status(root string) State {
	b, err := os.ReadFile(rp(root, Marker))
	if err != nil {
		return State{}
	}
	var m markerFile
	_ = json.Unmarshal(b, &m)
	return State{On: true, Since: m.Since, By: m.By}
}

// Journal is one program run. A nil or switched-off Journal does nothing.
type Journal struct {
	root  string
	op    string
	prog  string
	now   func() time.Time
	start time.Time
	on    bool
}

// Open starts the record of one run (a "start" line) when the journal is on; otherwise it returns a Journal that does nothing.
func Open(root string, env func(string) string, prog string, argv []string, now func() time.Time) *Journal {
	if now == nil {
		now = time.Now
	}
	j := &Journal{root: root, prog: prog, now: now}
	if !Enabled(root, env) {
		return j
	}
	j.on = true
	j.op = newOp()
	j.start = now()
	prune(root, j.start)
	ssh := false
	if env != nil {
		ssh = env("SSH_CONNECTION") != ""
	}
	j.write(Entry{Time: j.start, Kind: "start", PID: os.Getpid(), PPID: os.Getppid(), Version: version.Version, SSH: ssh, Argv: RedactArgv(argv)})
	return j
}

// Op is the id that ties the lines of one run together ("" when off).
func (j *Journal) Op() string {
	if j == nil {
		return ""
	}
	return j.op
}

// Event records a named step of the run (kind "step" or another short word) with a message.
func (j *Journal) Event(kind, msg string) {
	if j == nil || !j.on {
		return
	}
	j.write(Entry{Time: j.now(), Kind: kind, Msg: RedactText(msg)})
}

// End records the exit status and the run's duration.
func (j *Journal) End(code int) {
	if j == nil || !j.on {
		return
	}
	t := j.now()
	j.write(Entry{Time: t, Kind: "end", Code: code, MS: msBetween(j.start, t)})
}

// Wrap returns a Runner that records every command it runs; when the journal is off it returns inner itself.
func (j *Journal) Wrap(inner apply.Runner) apply.Runner {
	if j == nil || !j.on || inner == nil {
		return inner
	}
	return &runner{inner: inner, j: j}
}

type runner struct {
	inner apply.Runner
	j     *Journal
}

func (r *runner) Run(ctx context.Context, c apply.Cmd) apply.Result {
	t := r.j.now()
	res := r.inner.Run(ctx, c)
	e := execEntry(c, res, t, r.j.now())
	r.j.write(e)
	return res
}

// LiveRunner is the daemon's runner: it checks the switch at each command, so `dmzctl journal on` takes effect without a restart.
type LiveRunner struct {
	Inner apply.Runner
	Root  string
	Env   func(string) string
	Prog  string
	Now   func() time.Time
	once  sync.Once
	op    string
}

func (l *LiveRunner) Run(ctx context.Context, c apply.Cmd) apply.Result {
	if !Enabled(l.Root, l.Env) {
		return l.Inner.Run(ctx, c)
	}
	now := l.Now
	if now == nil {
		now = time.Now
	}
	l.once.Do(func() { l.op = newOp() })
	t := now()
	res := l.Inner.Run(ctx, c)
	e := execEntry(c, res, t, now())
	e.Op, e.Prog, e.PID = l.op, l.Prog, os.Getpid()
	appendLine(l.Root, e)
	return res
}

func execEntry(c apply.Cmd, res apply.Result, t, end time.Time) Entry {
	e := Entry{Time: t, Kind: "exec", Code: res.Code, MS: msBetween(t, end), StdinBytes: len(c.Stdin)}
	if c.Shell != "" {
		e.Shell = RedactText(c.Shell)
	} else {
		e.Argv = RedactArgv(c.Argv)
	}
	if res.Err != nil {
		e.Err = RedactText(res.Err.Error())
	}
	if !res.OK() && !quietOutput(c) {
		e.Stderr = RedactText(tailOf(res.Stderr, tailErr))
		e.Stdout = RedactText(tailOf(res.Stdout, tailOut))
	}
	return e
}

func (j *Journal) write(e Entry) {
	e.Op, e.Prog = j.op, j.prog
	if e.PID == 0 && e.Kind != "exec" {
		e.PID = os.Getpid()
	}
	appendLine(j.root, e)
}

// appendLine writes one line; every failure is ignored (R-LOG-12: the journal never fails an operation).
func appendLine(root string, e Entry) {
	if e.UID == 0 {
		e.UID = os.Getuid()
	}
	dir := rp(root, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, e.Time.UTC().Format("2006-01-02")+".jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

var dayFile = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})\.jsonl$`)

func prune(root string, now time.Time) {
	dir := rp(root, Dir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := now.UTC().AddDate(0, 0, -(KeepDays - 1)).Format("2006-01-02")
	for _, d := range ents {
		m := dayFile.FindStringSubmatch(d.Name())
		if m != nil && m[1] < cutoff {
			_ = os.Remove(filepath.Join(dir, d.Name()))
		}
	}
}

func newOp() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(b))
}

func msBetween(a, b time.Time) int64 {
	if d := b.Sub(a).Milliseconds(); d > 0 {
		return d
	}
	return 0
}

func tailOf(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

// quietOutput: commands whose output is or can be key material, and every command given stdin (it may carry a secret, and its output may echo it).
func quietOutput(c apply.Cmd) bool {
	if c.Stdin != "" {
		return true
	}
	if len(c.Argv) == 0 {
		return strings.Contains(c.Shell, "genkey") || strings.Contains(c.Shell, "showconf") || strings.Contains(c.Shell, "openssl")
	}
	switch filepath.Base(c.Argv[0]) {
	case "openssl", "gpg", "chpasswd", "ssh-keygen":
		return true
	case "wg":
		if len(c.Argv) > 1 {
			switch c.Argv[1] {
			case "genkey", "genpsk", "pubkey", "showconf":
				return true
			}
		}
	}
	return false
}

const secretWords = `password|passwd|pass|secret|token|psk|key|auth`

var (
	flagWithValue = regexp.MustCompile(`(?i)^(-{1,2}[a-z0-9_-]*(?:` + secretWords + `)[a-z0-9_-]*)=(.+)$`)
	flagAlone     = regexp.MustCompile(`(?i)^-{1,2}[a-z0-9_-]*(?:` + secretWords + `)[a-z0-9_-]*$`)
	userFlag      = regexp.MustCompile(`^(-u|--user|--proxy-user)$`)
	inText        = regexp.MustCompile(`(?i)(-{1,2}[a-z0-9_-]*(?:` + secretWords + `)[a-z0-9_-]*|-u|--user)(=|\s+)('[^']*'|"[^"]*"|\S+)`)
	keyValue      = regexp.MustCompile(`(?i)\b((?:private|preshared)[ _-]?key|password|secret|token)(\s*[=:]\s*)\S+`)
	authHeader    = regexp.MustCompile(`(?i)(authorization:\s*)[^'"\n]*`)
)

// RedactArgv blanks the values of secret-named flags (--token X, --password=X), the user:password of curl's -u and any Authorization header.
func RedactArgv(argv []string) []string {
	if argv == nil {
		return nil
	}
	out := make([]string, len(argv))
	blankNext := false
	for i, a := range argv {
		switch {
		case blankNext:
			out[i], blankNext = "***", false
		case strings.Contains(strings.ToLower(a), "authorization:"):
			out[i] = authHeader.ReplaceAllString(a, "${1}***")
		case flagWithValue.MatchString(a):
			out[i] = flagWithValue.ReplaceAllString(a, "${1}=***")
		case flagAlone.MatchString(a) || userFlag.MatchString(a):
			out[i], blankNext = a, true
		default:
			out[i] = keyValue.ReplaceAllString(a, "${1}${2}***")
		}
	}
	return out
}

// RedactText applies the same rules to a shell line or a message.
func RedactText(s string) string {
	s = authHeader.ReplaceAllString(s, "${1}***")
	s = inText.ReplaceAllString(s, "${1}${2}***")
	return keyValue.ReplaceAllString(s, "${1}${2}***")
}

// Read returns the entries at or after since (zero: all), of one op when op is not empty, oldest first.
func Read(root string, since time.Time, op string) ([]Entry, error) {
	files, err := filepath.Glob(filepath.Join(rp(root, Dir), "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []Entry
	for _, f := range files {
		m := dayFile.FindStringSubmatch(filepath.Base(f))
		if m == nil || (!since.IsZero() && m[1] < since.UTC().Format("2006-01-02")) {
			continue
		}
		fh, err := os.Open(f)
		if err != nil {
			return out, err
		}
		s := bufio.NewScanner(fh)
		s.Buffer(make([]byte, 1<<20), 1<<20)
		for s.Scan() {
			var e Entry
			if json.Unmarshal(s.Bytes(), &e) != nil {
				continue
			}
			if (!since.IsZero() && e.Time.Before(since)) || (op != "" && e.Op != op) {
				continue
			}
			out = append(out, e)
		}
		fh.Close()
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Time.Before(out[b].Time) })
	return out, nil
}

// Format is one human line of an entry.
func Format(e Entry) string {
	ts := e.Time.Local().Format("2006-01-02 15:04:05.000")
	switch e.Kind {
	case "start":
		where := "console"
		if e.SSH {
			where = "ssh"
		}
		return fmt.Sprintf("%s %s start %s %s (uid %d, %s, %s)", ts, e.Op, e.Prog, strings.Join(e.Argv, " "), e.UID, where, e.Version)
	case "exec":
		cmd := strings.Join(e.Argv, " ")
		if e.Shell != "" {
			cmd = "sh -c " + e.Shell
		}
		s := fmt.Sprintf("%s %s   exec [%d] %dms %s", ts, e.Op, e.Code, e.MS, cmd)
		if e.Err != "" {
			s += " (" + e.Err + ")"
		}
		if e.Stderr != "" {
			s += "\n      stderr: " + strings.ReplaceAll(e.Stderr, "\n", "\n              ")
		}
		return s
	case "end":
		return fmt.Sprintf("%s %s end   %s exit %d after %dms", ts, e.Op, e.Prog, e.Code, e.MS)
	default:
		return fmt.Sprintf("%s %s   %s %s", ts, e.Op, e.Kind, e.Msg)
	}
}
