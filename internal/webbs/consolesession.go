// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// R-WEB-53 (the console is always visible) and R-WEB-52 (one driver): the console's main loop. Every wait for input prints a prompt line that names what can be
// typed; `status` answers at every prompt; the web page's doings are one line each; pairing prints a framed block; the node that does not drive accepts no input.

// ConsoleEnv is what the loop needs from dmzd-webbs.
type ConsoleEnv struct {
	Srv      *Server
	Home     string // the operating user's home, for the status files
	Lines    <-chan string
	Ask      AskFunc // prints a prompt, returns the answer (R-WEB-40)
	Out      io.Writer
	OfferFix func()        // the fix dialog (R-WEB-33); nil when there is none
	Quit     func()        // stops dmzd-webbs, as Ctrl-C does
	Tick     time.Duration // how often the loop looks at the state (default 250 ms)
	Takeover string        // the takeover status file (tests); default TakeoverStatusFile
	Color    bool          // bold prompt: only on a terminal that says so (ColorOK)
}

// ColorOK is whether colour or bold may be used on f: a terminal, TERM not dumb, NO_COLOR unset.
func ColorOK(f *os.File, getenv func(string) string) bool {
	if getenv("NO_COLOR") != "" || getenv("TERM") == "" || getenv("TERM") == "dumb" {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// ConsoleSession is one run of the loop.
type ConsoleSession struct {
	env  ConsoleEnv
	mu   sync.Mutex // the output
	out  io.Writer
	need atomic.Bool // a prompt has to be printed before the next wait

	annLink, annBy bool
	lastFlow       string
	lastLine       string
	handed         bool
}

// NewConsoleSession attaches the console sink to the activity log and returns the session.
func NewConsoleSession(env ConsoleEnv) *ConsoleSession {
	if env.Tick == 0 {
		env.Tick = 250 * time.Millisecond
	}
	c := &ConsoleSession{env: env, lastFlow: "?"}
	c.need.Store(true)
	c.out = &lockedWriter{c: c}
	env.Srv.opt.Activity.SetSink(func(ts time.Time, ev string, f map[string]string) {
		if l, ok := WebLine(ts, ev, f); ok {
			c.say(l + "\n")
			c.need.Store(true)
		}
	})
	return c
}

type lockedWriter struct{ c *ConsoleSession }

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	_, err := w.c.env.Out.Write([]byte(wrapLines(plainASCII(string(p)))))
	return len(p), err
}

// wrapLines breaks every line over 78 columns at spaces, keeping its indent and indenting the rest by two more: 80 columns, nothing cut (R-WEB-53).
func wrapLines(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if len(l) <= 78 {
			out = append(out, l)
			continue
		}
		ind := len(l) - len(strings.TrimLeft(l, " "))
		for i, w := range wrapText(strings.TrimSpace(l), 78-ind-2) {
			if i == 0 {
				out = append(out, strings.Repeat(" ", ind)+w)
			} else {
				out = append(out, strings.Repeat(" ", ind+2)+w)
			}
		}
	}
	return strings.Join(out, "\n")
}

// expectWrapped is ExpectationText as the console prints it.
func expectWrapped(step Step, paired bool) string { return wrapLines(ExpectationText(step, paired)) }

func (c *ConsoleSession) say(s string) { _, _ = c.out.Write([]byte(s)) }

// WebLine is the console's one line for an event of the activity log, with its time: what the page did. It prints only fields that are safe (R-WEB-41: never a
// secret, a code or a file's content); an event that is not the page's doing gives ok false.
func WebLine(ts time.Time, event string, f map[string]string) (string, bool) {
	var s string
	switch event {
	case "login-accepted":
		s = "web: login accepted from " + f["from"]
	case "page-opened":
		s = "web: page opened by " + f["from"]
	case "import-loaded":
		s = "web: import loaded (" + f["files"] + " file(s))"
	case "conversion-done":
		if f["report"] == "none" {
			s = "web: conversion done (no report)"
		} else {
			s = fmt.Sprintf("web: conversion done: %s mapped, %s to review, %s not migrated", f["mapped"], f["review"], f["not_migrated"])
		}
	case "draft-saved":
		s = "web: draft saved: " + f["path"]
	case "peer-draft-sent":
		s = "web: draft sent to " + f["peer"] + ": " + f["result"]
	case "peer-draft-received":
		s = "web: draft received from " + f["peer"] + ": " + f["result"]
	case "flow-step":
		s = "web: step " + f["step"] + " complete"
	case "flow-back":
		s = "web: went back to step " + f["to"]
	case "flow-skip":
		s = "web: steps " + f["steps"] + " skipped"
	case "install-asked":
		s = "install asked: " + f["path"]
	case "install-run":
		s = "install run (exit " + f["exit"] + ")"
	case "takeover-run":
		s = "takeover run (exit " + f["exit"] + ")"
	case "driver":
		s = "driver: " + f["who"]
	case "driver-refused":
		s = "web: " + f["route"] + " refused, " + f["driver"] + " drives"
	default:
		return "", false
	}
	return fit(ts.Format("15:04:05")+" "+s, 78), true
}

// Frame is lines in a box of 78 columns.
func Frame(lines ...string) string {
	rule := "+" + strings.Repeat("-", 76) + "+\n"
	var b strings.Builder
	b.WriteString(rule)
	for _, l := range lines {
		for _, w := range wrapText(l, 74) {
			fmt.Fprintf(&b, "| %-74s |\n", w)
		}
	}
	b.WriteString(rule)
	return b.String()
}

// PairedBlock is the block printed when pairing succeeded (R-WEB-53, R-WEB-52): who drives, and on the node that does not, why nothing can be typed.
func PairedBlock(self, peer string, drives bool) string {
	if drives {
		return Frame("PAIRED with "+peer+".", self+" (this node) drives: the form in the browser now sets both nodes.",
			"Ctrl-C stops dmzd-webbs here; nothing has been installed by this run.")
	}
	return Frame("PAIRED with "+peer+".", peer+" drives.",
		"This console no longer accepts input until the configuration is executed on "+peer+". Nothing to type here; run 'dmzd-webbs status' from another terminal to watch.",
		"Ctrl-C stops dmzd-webbs here; nothing has been installed by this run.")
}

// Prompt is the line printed at every wait of the main loop: what can be typed now.
func (c *ConsoleSession) Prompt() string {
	cmds := []string{}
	if p := c.env.Srv.Pairing(); p != nil && c.env.Srv.PairError() == nil {
		cmds = append(cmds, "pair")
	}
	if c.env.OfferFix != nil && c.env.Srv.PairError() != nil {
		cmds = append(cmds, "fix")
	}
	cmds = append(cmds, "status")
	if c.env.Srv.Driver().Current() == DriverConsole {
		cmds = append(cmds, "release")
	}
	cmds = append(cmds, "help", "quit")
	p := "webbs> (" + strings.Join(cmds, ", ") + ")"
	if c.env.Color {
		p = "\x1b[1m" + p + "\x1b[0m"
	}
	return p
}

func (c *ConsoleSession) opts() StatusOpts {
	name := ""
	if p := c.env.Srv.Pairing(); p != nil {
		name = p.name
	}
	return StatusOpts{TakeoverFile: c.env.Takeover, Node: name}
}

// Status prints the status block. It changes nothing: it reads the state file and the log, after the loop has noted what the page did.
func (c *ConsoleSession) Status() {
	c.Observe()
	d := CollectStatus(c.env.Home, c.opts())
	d.Driver = c.env.Srv.Driver().Current()
	c.say(d.Render())
}

func (c *ConsoleSession) paired() bool {
	p := c.env.Srv.Pairing()
	return p != nil && (p.Link() != nil || p.PairedBy() != nil)
}

// Enter prints the expectations of the step the console is at (R-WEB-54).
func (c *ConsoleSession) Enter(flow string) {
	c.say(ExpectationText(nextStepOf(flow), c.paired()) + "\n")
	c.lastFlow = flow
}

// Observe notes what changed since the last look: a pairing (the framed block), a step completed (the expectations of the next), the hand-over.
func (c *ConsoleSession) Observe() {
	srv, act := c.env.Srv, c.env.Srv.opt.Activity
	if c.lastFlow == "?" {
		c.Enter(act.Flow())
	}
	if p := srv.Pairing(); p != nil {
		if l := p.Link(); l != nil && !c.annLink {
			c.annLink = true
			c.say(PairedBlock(p.name, l.Info.Name, true))
			c.need.Store(true)
		}
		if by := p.PairedBy(); by != nil && !c.annBy {
			c.annBy = true
			act.Event("paired-by", "peer", by.Name)
			c.say(PairedBlock(p.name, by.Name, false))
			c.need.Store(true)
		}
	}
	if f := act.Flow(); f != c.lastFlow {
		c.Enter(f)
		c.need.Store(true)
	}
	c.handed = srv.Driver().Current() == DriverPeer
}

// Handle runs one typed command; quit is true when the console should end.
func (c *ConsoleSession) Handle(ctx context.Context, line string) (quit bool) {
	srv := c.env.Srv
	d := srv.Driver()
	cmd := strings.ToLower(strings.TrimSpace(line))
	mutating := func() bool {
		if cur, ok := d.Take(DriverConsole); !ok {
			what, todo := DriverRefusal(cur)
			c.say(what + " " + todo + "\n")
			return false
		}
		return true
	}
	switch cmd {
	case "":
	case "status":
		c.Status()
	case "help", "?":
		c.say("Commands: pair (look for the other node and pair), status (where things stand, changes nothing), release (let the page drive again), fix (the pairing fix), quit (stop dmzd-webbs, as Ctrl-C does).\n")
	case "release":
		switch cur := d.Current(); {
		case d.Release(DriverConsole):
			c.say("Released: the page may change things now.\n")
		case cur == DriverNone:
			c.say("Nothing to release: nobody drives.\n")
		default:
			what, todo := DriverRefusal(cur)
			c.say(what + " " + todo + "\n")
		}
	case "pair":
		p := srv.Pairing()
		if p == nil || srv.PairError() != nil {
			c.say("Pairing is not available on this run: see the lines above, or type status.\n")
			break
		}
		if mutating() {
			p.ConsolePair(ctx, c.env.Ask, c.out)
		}
	case "fix":
		if c.env.OfferFix == nil {
			c.say("Nothing to fix here.\n")
			break
		}
		if mutating() {
			c.env.OfferFix()
		}
	case "quit", "exit":
		c.say("Stopping. Nothing was installed by this run; a draft that was saved stays where it is (type status to see it).\n")
		if c.env.Quit != nil {
			c.env.Quit()
		}
		return true
	default:
		c.say("Not a command here: " + fit(cmd, 40) + ". Type help.\n")
	}
	return false
}

// Run is the loop: the prompt, the commands and the live line, until ctx ends, the input ends or quit. While the peer drives it reads and ignores the input and
// prints a status line each time the state changes.
func (c *ConsoleSession) Run(ctx context.Context) {
	t := time.NewTicker(c.env.Tick)
	defer t.Stop()
	for {
		c.Observe()
		if c.handed {
			if l := CollectStatus(c.env.Home, c.opts()).Line(); l != c.lastLine {
				c.lastLine = l
				c.say(time.Now().Format("15:04:05") + " " + l + "\n")
			}
		} else {
			c.lastLine = ""
			if c.need.Load() {
				c.say(c.Prompt() + "\n")
				c.need.Store(false)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case l, ok := <-c.env.Lines:
			if !ok {
				return
			}
			if c.handed { // R-WEB-52: nothing is accepted until the configuration is executed
				continue
			}
			c.need.Store(true)
			if c.Handle(ctx, l) {
				return
			}
		}
	}
}
