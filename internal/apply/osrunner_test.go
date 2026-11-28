// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"testing"
	"time"
)

// R-SW-46 (rig run 956): a command that starts a daemon which keeps the output pipes (dhcpcd -b) returns once the command exits, with its output and its
// exit code; the apply does not wait for the daemon.
func TestOSRunner_RSW46_ADaemonHoldingThePipesDoesNotHoldTheApply(t *testing.T) {
	old := PipeWait
	PipeWait = 200 * time.Millisecond
	defer func() { PipeWait = old }()
	cases := []struct {
		name string
		cmd  Cmd
		code int
		out  string
	}{
		{"exit 0, a child keeps stdout", Cmd{Shell: "sleep 20 & echo started"}, 0, "started\n"},
		{"exit 3, a child keeps stdout", Cmd{Shell: "sleep 20 & echo failed; exit 3"}, 3, "failed\n"},
		{"plain", Cmd{Argv: []string{"echo", "hi"}}, 0, "hi\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			r := OSRunner{}.Run(context.Background(), c.cmd)
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("took %v: the runner waited for the child", d)
			}
			if r.Err != nil || r.Code != c.code || r.Stdout != c.out {
				t.Errorf("got code %d out %q err %v, want code %d out %q", r.Code, r.Stdout, r.Err, c.code, c.out)
			}
		})
	}
}
