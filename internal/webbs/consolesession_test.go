// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
func (s *syncBuf) Reset()                      { s.mu.Lock(); s.b.Reset(); s.mu.Unlock() }

type rig struct {
	f    *flow
	addr string
	act  *Activity
	home string
	out  *syncBuf
	sess *ConsoleSession
	in   chan string
}

func newRig(t *testing.T, name, code string) *rig {
	t.Helper()
	act, home := openAct(t)
	f, addr := pairFlowAct(t, name, code, act)
	r := &rig{f: f, addr: addr, act: act, home: home, out: &syncBuf{}, in: make(chan string, 8)}
	r.sess = NewConsoleSession(ConsoleEnv{Srv: f.s, Home: home, Lines: r.in, Out: r.out, Tick: 10 * time.Millisecond,
		Takeover: filepath.Join(t.TempDir(), "none.json"),
		Ask:      func(context.Context, string) (string, bool) { return "", false }})
	return r
}

// pairWith makes r drive a pair with other, through the console dialog, as an admin would.
func (r *rig) pairWith(t *testing.T, other *rig, otherCode string) {
	t.Helper()
	found := []Peer{{Name: other.f.s.Pairing().name, Addr: other.addr, FP: other.f.s.Pairing().fp}}
	r.f.s.Driver().Take(DriverConsole)
	r.f.s.Pairing().consoleWith(context.Background(), found, consoleScript(otherCode), r.sess.out)
	if r.f.s.Pairing().Link() == nil {
		t.Fatalf("not paired: %s", r.out.String())
	}
}

func squash(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	return s
}

func checkPlain(t *testing.T, what, s string) {
	t.Helper()
	for _, l := range strings.Split(s, "\n") {
		if len(l) > 80 {
			t.Errorf("%s: a line of %d columns: %q", what, len(l), l)
		}
		for _, c := range l {
			if c < 32 || c > 126 {
				t.Errorf("%s: not plain ASCII: %q in %q", what, c, l)
			}
		}
	}
}

func runLoop(ctx context.Context, r *rig) <-chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); r.sess.Run(ctx) }()
	return done
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// R-WEB-53: every wait for input prints a prompt line that names what can be typed.
func TestConsole_RWEB53_PromptNamesWhatCanBeTyped(t *testing.T) {
	r := newRig(t, "fw1", "aaaa2222")
	ctx, cancel := context.WithCancel(context.Background())
	done := runLoop(ctx, r)
	waitFor(t, "the prompt", func() bool { return strings.Contains(r.out.String(), "webbs> (pair, status, help, quit)") })
	r.in <- "bogus"
	waitFor(t, "the answer", func() bool { return strings.Contains(r.out.String(), "Not a command here: bogus. Type help.") })
	waitFor(t, "the prompt again", func() bool { return strings.Count(r.out.String(), "webbs> (pair, status, help, quit)") >= 2 })
	cancel()
	<-done
	checkPlain(t, "the console", r.out.String())

	// the pairing questions name the accepted answers
	var prompts []string
	ask := func(_ context.Context, p string) (string, bool) { prompts = append(prompts, p); return "", false }
	a, _ := pairFlow(t, "fw3", "cccc4444")
	a.s.Pairing().dialog(context.Background(), []Peer{{Name: "x", Addr: "a"}, {Name: "y", Addr: "b"}}, ask, &syncBuf{})
	if len(prompts) != 1 || !strings.Contains(prompts[0], "(1-2, or empty for 1)") {
		t.Fatalf("the choice prompt: %q", prompts)
	}
	prompts = nil
	pick := func(_ context.Context, p string) (string, bool) {
		prompts = append(prompts, p)
		if len(prompts) == 1 {
			return "1", true
		}
		return "", true
	}
	a.s.Pairing().dialog(context.Background(), []Peer{{Name: "x", Addr: "a"}, {Name: "y", Addr: "b"}}, pick, &syncBuf{})
	if len(prompts) != 2 || !strings.Contains(prompts[1], "Pairing code shown on x (type the code, or empty to give up)") {
		t.Fatalf("the code prompt: %q", prompts)
	}
}

// R-WEB-53: status before pairing; it is plain ASCII within 80 columns and changes nothing.
func TestConsole_RWEB53_StatusBeforePairingChangesNothing(t *testing.T) {
	r := newRig(t, "fw1", "aaaa2222")
	r.act.Step(StepStarted, "")
	st := filepath.Join(r.home, ".dmzd", "webbs.state")
	logp := filepath.Join(r.home, ".dmzd", "webbs.log")
	b0, _ := os.ReadFile(st)
	l0, _ := os.ReadFile(logp)
	drv0 := r.f.s.Driver().Current()
	r.out.Reset()
	r.sess.Handle(context.Background(), "status")
	raw := r.out.String()
	got := squash(raw)
	for _, want := range []string{"Step: 1 Device (nothing completed yet)", "Node: fw1, standalone (not paired)", "Peer: not paired",
		"Draft: none saved", "Peer draft: none", "Installed: nothing yet", "Takeover: none on record", "(who: page)"} {
		if !strings.Contains(got, want) {
			t.Errorf("status lacks %q:\n%s", want, got)
		}
	}
	checkPlain(t, "status", raw)
	b1, _ := os.ReadFile(st)
	l1, _ := os.ReadFile(logp)
	if string(b0) != string(b1) || string(l0) != string(l1) || r.f.s.Driver().Current() != drv0 {
		t.Errorf("status changed something:\nstate %q -> %q\nlog %q -> %q", b0, b1, l0, l1)
	}
}

// R-WEB-53, R-WEB-52: paired and driving; paired and handed over, with the framed block exactly as specified.
func TestConsole_RWEB53_PairedDrivingAndHandedOver(t *testing.T) {
	a := newRig(t, "fw1", "aaaa2222")
	b := newRig(t, "fw2", "bbbb3333")
	a.pairWith(t, b, "bbbb3333")
	a.sess.Observe()
	b.sess.Observe()
	wantDrive := "+----------------------------------------------------------------------------+\n" +
		"| PAIRED with fw2.                                                           |\n" +
		"| fw1 (this node) drives: the form in the browser now sets both nodes.       |\n" +
		"| Ctrl-C stops dmzd-webbs here; nothing has been installed by this run.      |\n" +
		"+----------------------------------------------------------------------------+\n"
	if !strings.Contains(a.out.String(), wantDrive) {
		t.Fatalf("driving block:\n%s", a.out.String())
	}
	wantHanded := "+----------------------------------------------------------------------------+\n" +
		"| PAIRED with fw1.                                                           |\n" +
		"| fw1 drives.                                                                |\n" +
		"| This console no longer accepts input until the configuration is executed   |\n" +
		"| on fw1. Nothing to type here; run 'dmzd-webbs status' from another         |\n" +
		"| terminal to watch.                                                         |\n" +
		"| Ctrl-C stops dmzd-webbs here; nothing has been installed by this run.      |\n" +
		"+----------------------------------------------------------------------------+\n"
	if !strings.Contains(b.out.String(), wantHanded) {
		t.Fatalf("hand-over block:\n%s", b.out.String())
	}
	checkPlain(t, "blocks", a.out.String()+b.out.String())

	a.out.Reset()
	a.sess.Handle(context.Background(), "status")
	raw := a.out.String()
	got := squash(raw)
	for _, w := range []string{"Node: fw1, drives the pair", "Peer: fw2, paired since ", "certificate " + ShortFP(b.f.s.Pairing().fp), "Driver: console", "(who: page)"} {
		if !strings.Contains(got, w) {
			t.Errorf("driving status lacks %q:\n%s", w, got)
		}
	}
	checkPlain(t, "driving status", raw)

	// the node that does not drive: status says so and the loop accepts no input
	b.out.Reset()
	b.sess.Handle(context.Background(), "status")
	raw = b.out.String()
	got = squash(raw)
	for _, w := range []string{"handed over to fw1", "Driver: peer", "(who: peer)", "wait until the configuration is executed on fw1"} {
		if !strings.Contains(got, w) {
			t.Errorf("handed-over status lacks %q:\n%s", w, got)
		}
	}
	checkPlain(t, "handed-over status", raw)
	ctx, cancel := context.WithCancel(context.Background())
	done := runLoop(ctx, b)
	waitFor(t, "the status line", func() bool { return strings.Contains(b.out.String(), "status: step 1 Device; handed over to fw1") })
	b.in <- "pair"
	b.in <- "quit"
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(b.out.String(), "webbs>") || strings.Contains(b.out.String(), "Stopping") || strings.Contains(b.out.String(), "Looking for") {
		t.Errorf("the handed-over console accepted input or printed a prompt:\n%s", b.out.String())
	}
	if n := strings.Count(b.out.String(), "status: step"); n != 1 {
		t.Errorf("the status line was printed %d times without a change", n)
	}
	// and the page of that node refuses a change, naming the driver
	rec := b.f.do(http.MethodPost, "/save", url.Values{}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The other node drives") {
		t.Errorf("a post on the handed-over node: %d\n%s", rec.Code, rec.Body.String())
	}
	cancel()
	<-done
}

// R-WEB-53: status with a draft saved, and with the takeover run (the takeover's status file and the timer's deadline are read; absence is tolerated).
func TestConsole_RWEB53_StatusDraftSavedAndTakeoverRun(t *testing.T) {
	r := newRig(t, "fw1", "aaaa2222")
	r.act.Event("draft-saved", "path", "/home/x/gateway.yml", "by", "self")
	r.act.Step(StepDraftSaved, "/home/x/gateway.yml")
	r.out.Reset()
	r.sess.Handle(context.Background(), "status")
	for _, w := range []string{"Draft: saved at /home/x/gateway.yml", "install the draft: sudo dmzd-webbs install /home/x/gateway.yml (who: console)"} {
		if !strings.Contains(squash(r.out.String()), w) {
			t.Errorf("draft status lacks %q:\n%s", w, r.out.String())
		}
	}
	r.act.Step(StepInstalled, "/etc/dmz/gateway.yml")
	r.act.Step(StepTakeoverRun, "/etc/dmz/gateway.yml")
	tf := filepath.Join(t.TempDir(), "takeover-status.json")
	if err := os.WriteFile(tf, []byte(`{"state":"done","confirm_deadline":"2026-11-21T12:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.sess.env.Takeover = tf
	r.out.Reset()
	r.sess.Handle(context.Background(), "status")
	raw := r.out.String()
	got := squash(raw)
	for _, w := range []string{"Installed: /etc/dmz/gateway.yml", "waits for 'sudo dmzctl host confirm' before 2026-11-21T12:00:00Z, else it rolls back", "confirm the takeover: sudo dmzctl host confirm"} {
		if !strings.Contains(got, w) {
			t.Errorf("takeover status lacks %q:\n%s", w, got)
		}
	}
	checkPlain(t, "takeover status", raw)
	// the subcommand reads the same files with no server
	var sub syncBuf
	RunStatus(&sub, r.home, StatusOpts{TakeoverFile: tf, Node: "fw1"})
	if !strings.Contains(squash(sub.String()), "Installed: /etc/dmz/gateway.yml") || !strings.Contains(sub.String(), "Recent:") {
		t.Errorf("dmzd-webbs status:\n%s", sub.String())
	}
	var none syncBuf
	RunStatus(&none, t.TempDir(), StatusOpts{TakeoverFile: "/nonexistent/x.json", Node: "n"})
	if !strings.Contains(squash(none.String()), "Step: 1 Device") {
		t.Errorf("status with no files:\n%s", none.String())
	}
}

// R-WEB-52: the page and the console drive one at a time, in both directions, with the way to release.
func TestConsole_RWEB52_DriverConflictsBothWays(t *testing.T) {
	r := newRig(t, "fw1", "aaaa2222")
	// the page takes the hold with its first change; the console's pair, fix and release refuse and say how
	if rec := r.f.do(http.MethodPost, "/pair/search", url.Values{}, nil); rec.Code == http.StatusConflict {
		t.Fatalf("the first change was refused: %s", rec.Body.String())
	}
	if r.f.s.Driver().Current() != DriverPage {
		t.Fatalf("driver = %s", r.f.s.Driver().Current())
	}
	r.out.Reset()
	r.sess.Handle(context.Background(), "pair")
	r.sess.Handle(context.Background(), "release")
	got := squash(r.out.String())
	if strings.Count(got, "The web page drives this session") != 2 || !strings.Contains(got, "Release on the page (/driver)") || strings.Contains(got, "Looking for") {
		t.Errorf("console while the page drives:\n%s", got)
	}
	r.out.Reset()
	r.sess.Handle(context.Background(), "status") // read-only is allowed
	if !strings.Contains(squash(r.out.String()), "Driver: page") {
		t.Errorf("status:\n%s", r.out.String())
	}
	if rec := r.f.do(http.MethodGet, "/driver", nil, nil); !strings.Contains(rec.Body.String(), "Release") {
		t.Errorf("/driver: %s", rec.Body.String())
	}
	if rec := r.f.do(http.MethodPost, "/release", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("release: %d", rec.Code)
	}
	// now the console takes it; the page's changes are refused with a page naming the console and `release`
	r.sess.Handle(context.Background(), "pair") // takes the hold, then the dialog runs and ends (nobody answers)
	if r.f.s.Driver().Current() != DriverConsole {
		t.Fatalf("driver = %s", r.f.s.Driver().Current())
	}
	for _, p := range []string{"/save", "/draft", "/pair/connect"} {
		rec := r.f.do(http.MethodPost, p, url.Values{}, nil)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The console drives this session") || !strings.Contains(rec.Body.String(), "Type release on the console") {
			t.Errorf("POST %s while the console drives: %d\n%s", p, rec.Code, rec.Body.String())
		}
	}
	if rec := r.f.do(http.MethodGet, "/", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("reading the form while the console drives: %d", rec.Code)
	}
	if rec := r.f.do(http.MethodPost, "/release", url.Values{}, nil); rec.Code != http.StatusConflict {
		t.Errorf("the page released the console's hold: %d", rec.Code)
	}
	r.out.Reset()
	r.sess.Handle(context.Background(), "release")
	if !strings.Contains(r.out.String(), "Released") || r.f.s.Driver().Current() != DriverNone {
		t.Errorf("release: %q, %s", r.out.String(), r.f.s.Driver().Current())
	}
	if rec := r.f.do(http.MethodPost, "/pair/search", url.Values{}, nil); rec.Code == http.StatusConflict {
		t.Errorf("the page is still refused after release")
	}
}

// R-WEB-52: the hold of a page that went away ends with its session; the unit rules of the type.
func TestDriver_RWEB52_TakeReleaseAndSessionEnd(t *testing.T) {
	now := time.Unix(1000, 0)
	d := &Driver{Now: func() time.Time { return now }, PageIdle: time.Minute}
	if d.Current() != DriverNone {
		t.Fatal("not none at first")
	}
	if _, ok := d.Take(DriverPage); !ok {
		t.Fatal("take")
	}
	if cur, ok := d.Take(DriverConsole); ok || cur != DriverPage {
		t.Errorf("the console took the page's hold: %s %v", cur, ok)
	}
	if _, ok := d.Take(DriverPage); !ok {
		t.Error("taking it again is not a conflict")
	}
	if d.Release(DriverConsole) {
		t.Error("a non-holder released")
	}
	now = now.Add(2 * time.Minute) // the page went away
	if d.Current() != DriverNone {
		t.Error("the hold of a silent page did not end")
	}
	if _, ok := d.Take(DriverConsole); !ok || !d.Release(DriverConsole) {
		t.Error("console take and release")
	}
	peer := true
	d.PeerHolds = func() bool { return peer }
	if cur, ok := d.Take(DriverConsole); ok || cur != DriverPeer || d.Release(DriverPeer) {
		t.Error("the peer's hold can be taken or released from here")
	}
	peer = false
	if d.Current() != DriverNone {
		t.Error("the peer's hold did not end with the execution")
	}
}

// R-WEB-53: each thing the page does is one console line with its time, never a secret or content.
func TestConsole_RWEB53_PageDoingsAreOneLineEach(t *testing.T) {
	r := newRig(t, "fw1", "aaaa2222")
	r.act.Redact("sekret-code-1")
	r.f.do(http.MethodGet, "/", nil, nil)
	r.act.Event("import-loaded", "files", "2")
	r.act.Event("conversion-done", "mapped", "40", "review", "3", "not_migrated", "2")
	r.act.Event("draft-saved", "path", "/home/x/gateway.yml", "by", "self")
	r.act.Event("peer-draft-sent", "peer", "fw2", "result", "ok")
	r.act.Event("peer-draft-received", "peer", "fw2", "result", "ok")
	r.act.Event("install-asked", "path", "/home/x/gateway.yml")
	r.act.Event("takeover-run", "exit", "0")
	r.act.Event("walk-answer", "area", "dhcp", "answer", "sekret-code-1") // not a console line
	got := r.out.String()
	for _, w := range []string{"web: login accepted from ", "web: page opened by ", "web: import loaded (2 file(s))", "web: conversion done: 40 mapped, 3 to review, 2 not migrated",
		"web: draft saved: /home/x/gateway.yml", "web: draft sent to fw2: ok", "web: draft received from fw2: ok", "install asked: /home/x/gateway.yml", "takeover run (exit 0)"} {
		if strings.Count(got, w) != 1 {
			t.Errorf("want one line %q in:\n%s", w, got)
		}
	}
	if strings.Contains(got, "sekret") || strings.Contains(got, "dhcp") {
		t.Errorf("a secret or an unlisted event reached the console:\n%s", got)
	}
	for _, l := range strings.Split(strings.TrimSpace(got), "\n") {
		if len(l) < 9 || l[2] != ':' || l[5] != ':' || l[8] != ' ' {
			t.Errorf("a line without its time: %q", l)
		}
	}
	checkPlain(t, "page lines", got)
}

// R-WEB-53: colour only on a terminal, off with NO_COLOR; a file is not a terminal.
func TestConsole_RWEB53_ColourOnlyOnATerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if ColorOK(f, env(map[string]string{"TERM": "xterm"})) {
		t.Error("a file is not a terminal")
	}
	if tty, err := os.Open("/dev/null"); err == nil { // a character device that is not a terminal still counts as one here; NO_COLOR and dumb still win
		defer tty.Close()
		if ColorOK(tty, env(map[string]string{"TERM": "xterm", "NO_COLOR": "1"})) || ColorOK(tty, env(map[string]string{"TERM": "dumb"})) {
			t.Error("NO_COLOR or a dumb terminal still got colour")
		}
	}
}

// R-WEB-54, R-WEB-53: the console prints the expectations of the step it enters.
func TestConsole_RWEB53_PrintsTheExpectationsOfTheStep(t *testing.T) {
	r := newRig(t, "fw1", "aaaa2222")
	r.sess.Observe()
	if !strings.Contains(r.out.String(), expectWrapped(StepDevice, false)) {
		t.Fatalf("step 1 expectations missing:\n%s", r.out.String())
	}
	r.out.Reset()
	r.act.FlowStep(StepDevice, nil)
	r.sess.Observe()
	if !strings.Contains(r.out.String(), expectWrapped(StepImport, false)) {
		t.Errorf("step 2 expectations missing:\n%s", r.out.String())
	}
	checkPlain(t, "expectations", r.out.String())
}
