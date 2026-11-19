// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func openAct(t *testing.T) (*Activity, string) {
	t.Helper()
	home := t.TempDir()
	a, err := OpenActivity(home)
	if err != nil {
		t.Fatal(err)
	}
	return a, home
}

func logText(t *testing.T, home string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, ".dmzd", "webbs.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pairFlowAct is pairFlow with an activity log.
func pairFlowAct(t *testing.T, name, code string, act *Activity) (*flow, string) {
	t.Helper()
	out := t.TempDir()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: out, StateDir: t.TempDir(), Code: "testcode", PairListen: "127.0.0.1:0", PairCode: code, PairName: name, Activity: act})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	addrs, err := s.Pairing().Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: s, h: s.routes(), out: out}
	f.login("testcode")
	return f, addrs[0]
}

// R-WEB-41: one line per record (time, run id, event, key=value), the folder 0700, the file 0600, rotated once above 1 MiB.
func TestActivity_RWEB41_LineFormatModesAndRotation(t *testing.T) {
	a, home := openAct(t)
	a.Event("start", "version", "1.0.0", "listen", "127.0.0.1:8444", "note", "has space")
	line := strings.TrimSpace(logText(t, home))
	re := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S+ ` + a.Run() + ` start version=1\.0\.0 listen=127\.0\.0\.1:8444 note="has space"$`)
	if !re.MatchString(line) {
		t.Fatalf("line = %q", line)
	}
	if len(a.Run()) != 6 {
		t.Errorf("run id %q", a.Run())
	}
	st, _ := os.Stat(filepath.Join(home, ".dmzd"))
	if st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", st.Mode().Perm())
	}
	lf, _ := os.Stat(filepath.Join(home, ".dmzd", "webbs.log"))
	if lf.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v", lf.Mode().Perm())
	}
	filler := strings.Repeat("x", 250)
	for i := 0; i < 5000; i++ { // 5000 * ~300 bytes is over 1 MiB
		a.Event("fill", "v", filler)
	}
	a.Event("after-rotation")
	if _, err := os.Stat(filepath.Join(home, ".dmzd", "webbs.log.1")); err != nil {
		t.Fatalf("no rotated log: %v", err)
	}
	cur := logText(t, home)
	if !strings.Contains(cur, "after-rotation") || len(cur) > activityMax {
		t.Errorf("the current log is %d bytes", len(cur))
	}
	if _, err := os.Stat(filepath.Join(home, ".dmzd", "webbs.log.2")); err == nil {
		t.Error("more than one rotated file kept")
	}
}

// R-WEB-41: with a nil Activity nothing happens and nothing panics.
func TestActivity_RWEB41_NilLogsNothing(t *testing.T) {
	var a *Activity
	a.Event("x")
	a.Step(StepStarted, "")
	a.Err("x", errors.New("e"))
	a.End(0)
	a.Redact("abcd")
	if a.LastTime() != "" || a.Run() != "" {
		t.Error("nil activity said something")
	}
}

// R-WEB-41: the home of the operating user: root under sudo uses SUDO_USER's, never /root.
func TestActivity_RWEB41_ResolveHome(t *testing.T) {
	lookup := func(n string) (*user.User, error) {
		if n == "admin" {
			return &user.User{HomeDir: "/home/admin"}, nil
		}
		return nil, errors.New("unknown user")
	}
	uh := func() (string, error) { return "/home/regular", nil }
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for _, tc := range []struct {
		name    string
		euid    int
		env     map[string]string
		want    string
		wantErr bool
	}{
		{"regular user", 1000, nil, "/home/regular", false},
		{"root under sudo", 0, map[string]string{"SUDO_USER": "admin"}, "/home/admin", false},
		{"root without sudo", 0, nil, "", true},
		{"root as SUDO_USER root", 0, map[string]string{"SUDO_USER": "root"}, "", true},
		{"unknown SUDO_USER", 0, map[string]string{"SUDO_USER": "nobody2"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveHome(tc.euid, env(tc.env), lookup, uh)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

// R-WEB-41: the events the server and the pairing channel write, with their fields.
func TestActivity_RWEB41_EventsOfTheRun(t *testing.T) {
	act, home := openAct(t)
	a, aAddr := pairFlowAct(t, "fw1", "aaaa2222", act)
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	_ = b
	good := "hostname: fw1\n"
	a.do(http.MethodPost, "/edit/load", url.Values{"yaml": {good}, "report": {"# Migration report\n\n2 to review, 3 not migrated, 41 mapped.\n"}}, nil)
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: b.s.Pairing().fp}}
	var out strings.Builder
	a.s.Pairing().consoleWith(context.Background(), found, consoleScript("bbbb3333"), &out)
	if _, err := a.s.writeDraftBy([]byte(good), ""); err != nil {
		t.Fatal(err)
	}
	// the peer sends this node a draft: the node receives it
	if _, err := b.s.Pairing().Connect(context.Background(), aAddr, "aaaa2222"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.Pairing().Link().Send([]byte("not: [valid")); err == nil {
		t.Fatal("an invalid draft was taken")
	}
	got := logText(t, home)
	for _, want := range []string{
		" import-loaded files=1", " conversion-done mapped=41 review=2 not_migrated=3",
		" pair-dialog-started found=1", " pair-started peer=fw2 fp=", " pair-ended peer=fw2 outcome=paired fp=", " pair-dialog-ended outcome=paired",
		" draft-saved path=", " by=self", " step step=draft-saved", " step step=converted",
		` peer-draft-received result=failed error="the draft does not validate on this node" messages=`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the log has no %q:\n%s", want, got)
		}
	}
}

// R-WEB-41: no secret, pairing code, login code or file content reaches the log: not typed at the console, not in a draft, not in an error.
func TestActivity_RWEB41_NeverLogsSecrets(t *testing.T) {
	act, home := openAct(t)
	a, _ := pairFlowAct(t, "fw1", "aaaa2222", act)
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	const secret = "S3cretPassw0rdXYZ"
	const keyMaterial = "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkq"
	act.Redact("testcode", "aaaa2222")
	draft := "hostname: fw1\npassword: " + secret + "\nkey: " + keyMaterial + "\n"
	a.do(http.MethodPost, "/edit/load", url.Values{"yaml": {draft}, "yaml_peer": {draft}, "report": {"secret in report " + secret}}, nil)
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: b.s.Pairing().fp}}
	var out strings.Builder
	// the wrong code, the own code twice, then the right one on a fresh dialog: all of it is typed text
	a.s.Pairing().consoleWith(context.Background(), found, consoleScript("xxxxyyy2", "aaaa2222", "aaaa2222"), &out)
	a.s.Pairing().consoleWith(context.Background(), found, consoleScript("bbbb3333"), &out)
	// a draft that does not validate goes to the peer and back, and one is saved
	if _, err := a.s.sendPeer([]byte("password: " + secret + "\n")); err == nil {
		t.Fatal("an invalid draft was taken by the peer")
	}
	if _, err := a.s.writeDraftBy([]byte(draft), ""); err != nil {
		t.Fatal(err)
	}
	act.Err("test", errors.New("failed with testcode and aaaa2222 and "+"x"))
	act.Step(StepDraftSaved, "/tmp/gateway.yml")
	got := logText(t, home)
	state, _ := os.ReadFile(filepath.Join(home, ".dmzd", "webbs.state"))
	for _, bad := range []string{secret, keyMaterial, "BEGIN PRIVATE", "aaaa2222", "bbbb3333", "xxxxyyy2", "testcode", "hostname: fw1", "password:"} {
		if strings.Contains(got, bad) || strings.Contains(string(state), bad) {
			t.Errorf("the log or state holds %q:\n%s", bad, got)
		}
	}
	if !strings.Contains(got, "[redacted]") {
		t.Errorf("the registered codes were not redacted in the error:\n%s", got)
	}
	if len(got) == 0 {
		t.Fatal("empty log")
	}
}

// R-WEB-42: the state file is written atomically with mode 0600, holds the last step with path and time, and the next start reads it.
func TestActivity_RWEB42_StateFileAndLastTime(t *testing.T) {
	a, home := openAct(t)
	a.Step(StepStarted, "")
	a.Step(StepInstalled, "/etc/dmz/gateway.yml")
	sp := filepath.Join(home, ".dmzd", "webbs.state")
	st, err := os.Stat(sp)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("state: %v %v", st, err)
	}
	ents, _ := os.ReadDir(filepath.Join(home, ".dmzd"))
	for _, e := range ents {
		if strings.Contains(e.Name(), "tmp") {
			t.Errorf("a temporary file is left: %s", e.Name())
		}
	}
	b, _ := OpenActivity(home) // the next start
	if b.Prev == nil || b.Prev.Step != StepInstalled || b.Prev.Path != "/etc/dmz/gateway.yml" || b.Prev.Time == "" || b.Prev.Ended {
		t.Fatalf("prev = %+v", b.Prev)
	}
	if got := b.LastTime(); !strings.Contains(got, "installed /etc/dmz/gateway.yml") || !strings.Contains(got, "sudo dmzctl bootstrap") {
		t.Errorf("last time: %q", got)
	}
}

// R-WEB-42: what is said for each step the previous run stopped at; a clean end says nothing, except for a takeover that webbs cannot see confirmed.
func TestActivity_RWEB42_LastTimeBySteps(t *testing.T) {
	for _, tc := range []struct {
		step  string
		ended bool
		want  string
	}{
		{StepStarted, false, "ended before anything was done"},
		{StepImported, false, "import it again"},
		{StepConverted, false, "import it again"},
		{StepDraftSaved, false, "sudo dmzd-webbs install /p/gateway.yml"},
		{StepPeerSaved, false, "this node's draft was not saved"},
		{StepInstalled, false, "the takeover was not started: sudo dmzctl bootstrap"},
		{StepTakeoverRun, false, "the takeover was started but not confirmed: sudo dmzctl host confirm (if the machine is reachable), else wait for the rollback"},
		{StepTakeoverRun, true, "sudo dmzctl host confirm"},
		{StepDraftSaved, true, ""},
		{StepInstalled, true, ""},
	} {
		a := &Activity{Prev: &StepState{Step: tc.step, Path: "/p/gateway.yml", Ended: tc.ended}}
		got := a.LastTime()
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("%s ended=%v: %q, want %q", tc.step, tc.ended, got, tc.want)
		}
	}
}

// R-WEB-42: End keeps the last step and marks the run as ended, so the next start does not report an interruption.
func TestActivity_RWEB42_EndMarksTheRun(t *testing.T) {
	a, home := openAct(t)
	a.Step(StepDraftSaved, "/p")
	a.End(0)
	b, _ := OpenActivity(home)
	if b.Prev == nil || !b.Prev.Ended || b.Prev.Step != StepDraftSaved || b.LastTime() != "" {
		t.Fatalf("prev = %+v, last = %q", b.Prev, b.LastTime())
	}
	// a damaged state file never blocks the start
	_ = os.WriteFile(filepath.Join(home, ".dmzd", "webbs.state"), []byte("{broken"), 0o600)
	if c, err := OpenActivity(home); err != nil || c.Prev != nil {
		t.Fatalf("damaged state: %v %v", c, err)
	}
}

// R-WEB-43: the last N lines, 50 by default; a missing log is an error.
func TestActivity_RWEB43_TailLog(t *testing.T) {
	a, home := openAct(t)
	for _, n := range []string{"a", "b", "c", "d"} {
		a.Event(n)
	}
	got, err := TailLog(home, 2)
	if err != nil || len(got) != 2 || !strings.Contains(got[0], " c") || !strings.Contains(got[1], " d") {
		t.Fatalf("tail = %q, %v", got, err)
	}
	if all, _ := TailLog(home, 0); len(all) != 4 {
		t.Errorf("default tail = %d lines", len(all))
	}
	if _, err := TailLog(t.TempDir(), 5); err == nil {
		t.Error("a missing log was not an error")
	}
}

func TestActivity_RWEB41_ShortFP(t *testing.T) {
	if got := ShortFP("AB:CD:EF:01:23:45:67:89:ab:cd:ef:00"); got != "abcdef012345" {
		t.Errorf("ShortFP = %q", got)
	}
}
