// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"context"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// dialed records what the join's session was opened with (report-116): the login, the address and the pinned host key.
var dialed struct{ login, dest, key string }

// execLink is the test session: each command goes through the node's fake runner as `ssh LOGIN@DEST CMDLINE`, so sshFn answers it as before.
type execLink struct {
	b           *boot
	login, dest string
}

func (l execLink) Run(_ context.Context, cmdline string, stdin []byte, sudo bool) (string, string, error) {
	if sudo {
		cmdline = "sudo " + cmdline
	}
	r := l.b.c.ExecRaw(90*time.Second, apply.Cmd{Argv: []string{"ssh", l.login + "@" + l.dest, cmdline}, Stdin: string(stdin)})
	return r.Stdout, r.Stderr, r.Err
}

func (execLink) Close() {}

func init() {
	dialPrimary = func(b *boot, login, dest, key string) (primaryLink, error) {
		dialed.login, dialed.dest, dialed.key = login, dest, key
		return execLink{b, login, dest}, nil
	}
}
