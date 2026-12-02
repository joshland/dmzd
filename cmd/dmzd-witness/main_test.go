// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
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
