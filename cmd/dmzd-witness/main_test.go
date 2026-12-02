// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

func TestRun_RSW29_CommandLine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	if err := lease.SaveState(state, lease.State{Pair: "10", Holder: "sa-a", Epoch: 3}); err != nil {
		t.Fatal(err)
	}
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
		{"status prints the saved holder and epoch", []string{"status", "--state", state}, 0, `"epoch": 3`, ""},
		{"status of a missing file is the empty state", []string{"status", "--state", filepath.Join(dir, "none")}, 0, `"epoch": 0`, ""},
		{"serve with a key file that is not there", []string{"serve", "--key-file", filepath.Join(dir, "nokey")}, 1, "", "nokey"},
		{"serve with a bad flag", []string{"serve", "--nope"}, 2, "", ""},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != c.code || !strings.Contains(out.String(), c.out) || !strings.Contains(errb.String(), c.err) {
			t.Errorf("%s: exit %d out=%q err=%q, want %d / %q / %q", c.name, code, out.String(), errb.String(), c.code, c.out, c.err)
		}
	}
}

// R-SW-29: `dmzd-witness probe` reaches a running witness with the pair's key, prints holder and epoch and changes nothing; a wrong key or no witness is exit 1.
func TestProbe_RSW29_AnswersWithTheKeyAndNeverMovesTheLease(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "sync.key")
	if err := os.WriteFile(keyPath, []byte("rig-ha-sync-key-0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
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
	if rc := run(args, &out, &errb); rc != 0 || !strings.Contains(out.String(), `"kind": "info"`) || !strings.Contains(out.String(), `"epoch": 0`) {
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
