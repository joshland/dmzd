// SPDX-License-Identifier: GPL-2.0-only

package cli

import "os"

// R-DOC-11: mild colour on a terminal. Only a status label is painted (black on green, black on yellow, bold white on red); the text around it stays plain,
// and a painted label is exactly as wide on the screen as the plain one, so the caller pads the plain width and the columns do not move.

// ColorChoices are the values of --color.
var ColorChoices = []string{"auto", "always", "never"}

// ColorFlag is the --color option of a command that paints its status labels (R-DOC-11).
func ColorFlag() *Flag {
	return &Flag{Names: []string{"--color"}, Dest: "color", Kind: String, Default: "auto", Choices: ColorChoices, Metavar: "WHEN",
		Help: "colour the status labels: auto (stdout is a terminal, TERM is not dumb, NO_COLOR is not set), always or never"}
}

// StdoutIsTerminal reports whether the command's stdout is a terminal; tests replace it.
var StdoutIsTerminal = func(c *Ctx) bool {
	f, ok := c.Stdout.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// UseColor decides whether to paint (R-DOC-11). "always" and "never" are the user's word and win over the environment; "auto" (and an empty mode) paints
// only when NO_COLOR is unset or empty (no-color.org), TERM is set and is not "dumb", and stdout is a terminal.
func UseColor(mode string, env func(string) string, tty bool) bool {
	switch mode {
	case "always":
		return true
	case "never":
		return false
	}
	if env("NO_COLOR") != "" {
		return false
	}
	if t := env("TERM"); t == "" || t == "dumb" {
		return false
	}
	return tty
}

// Color is the decision for this command: its --color option (auto when the command has none) against the Ctx's environment and stdout.
func (c *Ctx) Color(a *Args) bool {
	return UseColor(a.Str("color"), c.Env, StdoutIsTerminal(c))
}

// Tone is what a status label says.
type Tone int

const (
	Good    Tone = iota // ok: black on green
	Caution             // warn: black on yellow
	Bad                 // a defect or an error: bold white on red
)

var toneSGR = map[Tone]string{Good: "30;42", Caution: "30;43", Bad: "1;37;41"}

// Paint wraps s in the tone's colour when on is true, else returns s unchanged.
func Paint(on bool, t Tone, s string) string {
	if !on || s == "" {
		return s
	}
	return "\x1b[" + toneSGR[t] + "m" + s + "\x1b[0m"
}
