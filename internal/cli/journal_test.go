// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
)

// TestExecute_RLOG12_JournalsTheRunAndItsCommands: with the journal on, a run is a start line, one exec line per command (a nested Execute adds a
// step, not a second copy of each command) and an end line with the exit status; with it off nothing is written.
func TestExecute_RLOG12_JournalsTheRunAndItsCommands(t *testing.T) {
	for _, on := range []bool{false, true} {
		root := t.TempDir()
		if on {
			_ = journal.SwitchOn(root, time.Now(), "test")
		}
		run := &apply.FakeRunner{}
		run.On(`^false`, apply.Result{Code: 1, Stderr: "boom"})
		var c *Ctx
		inner := &Spec{Name: "inner", Run: func(c *Ctx, a *Args) int { c.ExecRaw(time.Second, apply.Cmd{Argv: []string{"true"}}); return 0 }}
		outer := &Spec{Name: "dmzctl", Subs: []*Spec{{Name: "outer", Run: func(c *Ctx, a *Args) int {
			c.ExecRaw(time.Second, apply.Cmd{Argv: []string{"false"}})
			Execute(c, &Spec{Name: "dmzctl", Subs: []*Spec{inner}}, []string{"inner"})
			return 3
		}}}}
		c = &Ctx{Prog: "dmzctl", Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Runner: run, Now: time.Now, Ctx: context.Background(),
			Env: func(k string) string {
				if k == "DMZ_ROOT" {
					return root
				}
				return ""
			}}
		if rc := Execute(c, outer, []string{"outer"}); rc != 3 {
			t.Fatalf("rc %d", rc)
		}
		es, _ := journal.Read(root, time.Time{}, "")
		if !on {
			if len(es) != 0 {
				t.Errorf("off: %d lines", len(es))
			}
			continue
		}
		var kinds []string
		for _, e := range es {
			kinds = append(kinds, e.Kind)
		}
		if strings.Join(kinds, ",") != "start,exec,step,exec,end" {
			t.Fatalf("kinds %v", kinds)
		}
		if es[1].Code != 1 || es[1].Stderr != "boom" || es[4].Code != 3 || es[2].Msg != "dmzctl inner" {
			t.Errorf("lines %+v", es)
		}
		if len(run.Log) != 2 {
			t.Errorf("commands ran %v", run.Log)
		}
	}
}
