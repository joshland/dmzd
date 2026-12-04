// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
)

// Ctx is what a command runs with: its streams, the environment, the tools it may run and the clock. Tests replace all of them.
type Ctx struct {
	Prog   string
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
	Env    func(string) string
	Runner apply.Runner
	// Socket is the daemon's management socket; empty means there is none to use (tests, a scratch root). NewCtx sets $DMZ_SOCKET or DefaultSocket.
	Socket string
	Now    func() time.Time
	// Ctx is the cancellation context of the process.
	Ctx context.Context
	// Journal is the operations journal of this run (R-LOG-12); Execute opens it, a nested Execute adds to it.
	Journal *journal.Journal
	// Euid is the effective user id for the root rule (R-CLI-89); nil (tests, the other programs) applies no rule. dmzctl's main sets os.Geteuid.
	Euid func() int
	// AskKeep makes an edit applied through the daemon end in "Keep this change?" (R-CLI-93): set by the edit commands under `dmzctl change`.
	AskKeep bool
}

// NewCtx is the context of the real process.
func NewCtx(prog string) *Ctx {
	return &Ctx{Prog: prog, Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin, Env: os.Getenv, Runner: apply.OSRunner{}, Socket: socketFromEnv(), Now: time.Now, Ctx: context.Background()}
}

// UserError is a failure the user caused or can fix: `<prog>: <message>` on stderr and exit 1 (R-CLI-3).
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

// Errorf makes a UserError.
func Errorf(format string, a ...any) error { return &UserError{fmt.Sprintf(format, a...)} }

// Fail prints `<prog>: <message>` to stderr and returns 1.
func (c *Ctx) Fail(err error) int {
	fmt.Fprintf(c.Stderr, "%s: %s\n", c.Prog, err.Error())
	return 1
}

// Failf is Fail with a format.
func (c *Ctx) Failf(format string, a ...any) int { return c.Fail(Errorf(format, a...)) }

// Printf writes to stdout.
func (c *Ctx) Printf(format string, a ...any) { fmt.Fprintf(c.Stdout, format, a...) }

// Println writes a line to stdout.
func (c *Ctx) Println(a ...any) { fmt.Fprintln(c.Stdout, a...) }

// Root is $DMZ_ROOT (R-CLI-2).
func (c *Ctx) Root() string { return c.Env("DMZ_ROOT") }

// RP is a path below $DMZ_ROOT.
func (c *Ctx) RP(path string) string {
	if r := strings.TrimRight(c.Root(), "/"); r != "" {
		return r + "/" + strings.TrimLeft(path, "/")
	}
	return path
}

// ConfigPath is the gateway.yml a command works on: -c/--config, else $DMZ_CONFIG, else $DMZ_ROOT/etc/dmz/gateway.yml (R-CLI-2).
func (c *Ctx) ConfigPath(a *Args) string {
	if a != nil && a.Str("config") != "" {
		return a.Str("config")
	}
	return config.Path(c.Env)
}

// DefaultTimeout of a command run by Exec (R-CLI-5).
const DefaultTimeout = 30 * time.Second

// Exec runs a tool and returns its stdout. A missing binary is `<cmd>: command not found (is the package installed?)` and a timeout
// `<cmd line>: timed out after <n>s` (R-CLI-5). A non-zero exit returns the output with an *ExitError.
func (c *Ctx) Exec(timeout time.Duration, argv ...string) (string, error) {
	r := c.ExecRaw(timeout, apply.Cmd{Argv: argv})
	return r.Stdout, r.Err
}

// ExitError is a tool that ran and failed.
type ExitError struct {
	Cmd    string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	if s := strings.TrimSpace(e.Stderr); s != "" {
		return fmt.Sprintf("%s: %s", e.Cmd, s)
	}
	return fmt.Sprintf("%s: exit status %d", e.Cmd, e.Code)
}

// Result is the outcome of ExecRaw.
type Result struct {
	Stdout, Stderr string
	Code           int
	Err            error // not found, timed out, or *ExitError for a non-zero exit
}

// ExecRaw runs a command with a timeout and classifies the failure.
func (c *Ctx) ExecRaw(timeout time.Duration, cmd apply.Cmd) Result {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(c.Ctx, timeout)
	defer cancel()
	r := c.Runner.Run(ctx, cmd)
	res := Result{Stdout: r.Stdout, Stderr: r.Stderr, Code: r.Code}
	name := cmd.String()
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		res.Err = Errorf("%s: timed out after %ds", name, int(timeout.Seconds()))
	case r.Err != nil:
		first := name
		if len(cmd.Argv) > 0 {
			first = cmd.Argv[0]
		}
		var errno syscall.Errno
		if errors.As(r.Err, &errno) && !errors.Is(r.Err, os.ErrNotExist) && !errors.Is(r.Err, exec.ErrNotFound) {
			// fork or exec failed for a system reason (no processes, no memory, too many open files, permission): say so, it is not a missing package (R-CLI-5)
			res.Err = Errorf("%s: could not start: %v", first, r.Err)
		} else {
			res.Err = Errorf("%s: command not found (is the package installed?)", first)
		}
	case r.Code != 0:
		res.Err = &ExitError{Cmd: name, Code: r.Code, Stderr: r.Stderr}
	}
	return res
}

func socketFromEnv() string {
	if s := os.Getenv("DMZ_SOCKET"); s != "" {
		return s
	}
	return DefaultSocket
}
