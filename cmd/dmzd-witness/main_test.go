// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
)

func TestRun_RSW29_CommandLine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	if err := lease.SaveState(state, lease.State{Pair: "10", Holder: "sa-a", Epoch: 3}); err != nil {
		t.Fatal(err)
	}
	none := filepath.Join(dir, "no-status.json")
	cases := []struct {
		name string
		args []string
		code int
		out  string
		err  string
	}{
		{"no arguments", nil, 2, "", "usage"},
		{"version", []string{"--version"}, 0, "dmzd-witness ", ""},
		{"unknown command", []string{"frobnicate"}, 2, "", "unknown command"},
		{"status with no running witness prints the saved holder and epoch", []string{"status", "--status-file", none, "--state", state}, 0, `"epoch": 3`, ""},
		{"status says not running", []string{"status", "--status-file", none, "--state", state}, 0, `"mode": "not running"`, ""},
		{"status of a missing state file is the empty state", []string{"status", "--status-file", none, "--state", filepath.Join(dir, "none")}, 0, `"epoch": 0`, ""},
		{"serve with a key file that is not there", []string{"serve", "--pair", "10", "--key-file", filepath.Join(dir, "nokey")}, 1, "", "nokey"},
		{"serve with a bad flag", []string{"serve", "--nope"}, 2, "", ""},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != c.code || !strings.Contains(out.String(), c.out) || !strings.Contains(errb.String(), c.err) {
			t.Errorf("%s: exit %d out=%q err=%q, want %d / %q / %q", c.name, code, out.String(), errb.String(), c.code, c.out, c.err)
		}
	}
}

func TestStatus_RSW29_ShowsTheLiveModeFromTheStatusFile(t *testing.T) {
	dir := t.TempDir()
	sf := filepath.Join(dir, "status.json")
	_ = os.WriteFile(sf, []byte(`{"pair":"17","mode":"startup","start_left_ms":12000,"confirmations":{"sa-a":1},"holder":"","epoch":0}`), 0o600)
	var out, errb bytes.Buffer
	if rc := run([]string{"status", "--status-file", sf, "--state", filepath.Join(dir, "x")}, &out, &errb); rc != 0 ||
		!strings.Contains(out.String(), `"mode": "startup"`) || !strings.Contains(out.String(), `"start_left_ms": 12000`) || !strings.Contains(out.String(), `"version"`) {
		t.Errorf("rc %d out %q err %q", rc, out.String(), errb.String())
	}
}

// R-SW-29: `dmzd-witness probe` reaches a running witness with the pair's key, prints holder, epoch and mode and changes nothing; a wrong key or no witness is exit 1.
func TestProbe_RSW29_AnswersWithTheKeyAndNeverMovesTheLease(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "witness.key")
	if err := os.WriteFile(keyPath, []byte("rig-witness-key-0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(keyPath)
	key = bytes.TrimSpace(key)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	s, err := witness.NewServer("10", "w", key, "", lease.DefaultL, lease.DefaultG)
	if err != nil {
		t.Fatal(err)
	}
	s.Logf = nil
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc) }()
	defer func() { cancel(); <-done }()

	var out, errb bytes.Buffer
	args := []string{"probe", "--addr", pc.LocalAddr().String(), "--pair", "10", "--node", "sa-a", "--key-file", keyPath}
	if rc := run(args, &out, &errb); rc != 0 || !strings.Contains(out.String(), `"kind": "info"`) || !strings.Contains(out.String(), `"epoch": 0`) || !strings.Contains(out.String(), `"mode": "established"`) {
		t.Fatalf("probe: rc %d out %q err %q", rc, out.String(), errb.String())
	}
	if st := s.State(); st.Holder != "" || st.Epoch != 0 {
		t.Errorf("a probe moved the lease: %+v", st)
	}
	badKey := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(badKey, []byte("another-key-0123456789abcdef0123456789abcdef\n"), 0o600)
	out.Reset()
	errb.Reset()
	if rc := run([]string{"probe", "--addr", pc.LocalAddr().String(), "--pair", "10", "--key-file", badKey}, &out, &errb); rc != 1 {
		t.Errorf("a wrong key must get no answer, rc %d", rc)
	}
	if rc := run([]string{"probe", "--pair", "10"}, &out, &errb); rc != 2 {
		t.Errorf("probe without --addr: rc %d", rc)
	}
}

func TestKeygen_RSW29_MakesAnIndependentKey0600AndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ha", "witness.key")
	var out, errb bytes.Buffer
	if rc := run([]string{"keygen", "--key-file", p}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d %s", rc, errb.String())
	}
	fi, _ := os.Stat(p)
	b, _ := os.ReadFile(p)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) < 32 || fi.Mode().Perm() != 0o600 {
		t.Errorf("key %q mode %v: %v", b, fi.Mode().Perm(), err)
	}
	errb.Reset()
	if rc := run([]string{"keygen", "--key-file", p}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "never overwritten") {
		t.Errorf("a second keygen must refuse: rc %d %q", rc, errb.String())
	}
	if b2, _ := os.ReadFile(p); !bytes.Equal(b, b2) {
		t.Error("the key was overwritten")
	}
	q := filepath.Join(dir, "second.key")
	run([]string{"keygen", "--key-file", q}, &out, &errb)
	if b3, _ := os.ReadFile(q); bytes.Equal(b, b3) {
		t.Error("two keys must differ")
	}
}

func TestStop_RSW29_MaintenanceLeavesTheIntentThenStopsTheUnit(t *testing.T) {
	dir := t.TempDir()
	intent := filepath.Join(dir, "run", "intent.json")
	var stopped []string
	oldSys, oldSig := runSystemctl, signalPid
	defer func() { runSystemctl, signalPid = oldSys, oldSig }()
	runSystemctl = func(unit string) error { stopped = append(stopped, "unit:"+unit); return nil }
	signalPid = func(pid int) error { stopped = append(stopped, "pid"); return nil }

	var out, errb bytes.Buffer
	if rc := run([]string{"stop", "--maintenance", "--back", "30m", "--intent-file", intent}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d %s", rc, errb.String())
	}
	in, ok := witness.ReadIntent(intent)
	if !ok || in.Why != "maintenance" || in.BackMS != 1_800_000 || len(stopped) != 1 || stopped[0] != "unit:dmzd-witness" || !strings.Contains(out.String(), "shutdown-planned") {
		t.Errorf("intent %+v %v, stopped %v, out %q", in, ok, stopped, out.String())
	}
	// a plain stop leaves no intent
	_ = os.Remove(intent)
	stopped = nil
	if rc := run([]string{"stop", "--intent-file", intent}, &out, &errb); rc != 0 {
		t.Fatal(rc)
	}
	if _, ok := witness.ReadIntent(intent); ok || len(stopped) != 1 {
		t.Errorf("a plain stop wrote an intent or did not stop: %v", stopped)
	}
	// --back needs --maintenance
	errb.Reset()
	if rc := run([]string{"stop", "--back", "5m", "--intent-file", intent}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "--maintenance") {
		t.Errorf("rc %d %q", rc, errb.String())
	}
	// a box without systemd: the pidfile
	pf := filepath.Join(dir, "w.pid")
	_ = os.WriteFile(pf, []byte("4242\n"), 0o644)
	stopped = nil
	if rc := run([]string{"stop", "--pidfile", pf, "--intent-file", intent}, &out, &errb); rc != 0 || len(stopped) != 1 || stopped[0] != "pid" {
		t.Errorf("pidfile stop: rc %d %v", rc, stopped)
	}
}
