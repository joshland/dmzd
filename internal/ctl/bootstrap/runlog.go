// SPDX-License-Identifier: GPL-2.0-only
package bootstrap

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// LogDir holds the run logs of bootstrap, beside those of `ha peer setup` and `ha add` (R-CLI-114).
const LogDir = "/var/log/dmz"

// tokenRE matches a pairing token: the log keeps that one was shown or used, never the token itself (R-CLI-114).
var tokenRE = regexp.MustCompile(`dmzpair1\.[A-Za-z0-9_\-.=]+`)

func redactToken(s string) string { return tokenRE.ReplaceAllString(s, "dmzpair1.<redacted>") }

// lineRedactor buffers to whole lines, so a token split over two writes is still redacted, and writes them redacted to w.
type lineRedactor struct {
	w   io.Writer
	buf bytes.Buffer
}

func (l *lineRedactor) Write(p []byte) (int, error) {
	l.buf.Write(p)
	for {
		i := bytes.IndexByte(l.buf.Bytes(), '\n')
		if i < 0 {
			return len(p), nil
		}
		line := string(l.buf.Next(i + 1))
		if _, err := io.WriteString(l.w, redactToken(line)); err != nil {
			return len(p), nil // R-CLI-114: the log never fails the run
		}
	}
}

func (l *lineRedactor) flush() {
	if l.buf.Len() > 0 {
		_, _ = io.WriteString(l.w, redactToken(l.buf.String())+"\n")
		l.buf.Reset()
	}
}

// openRunLog starts the run log of one bootstrap (R-CLI-114): everything the run prints also goes to /var/log/dmz/bootstrap-<UTC time>.log (0600),
// after a header with the version, the time and the options, with every pairing token redacted. A log that cannot be opened is a note, never a
// failure. The returned function writes the exit status and closes the log.
func openRunLog(c *cli.Ctx, a *cli.Args) func(rc int) {
	if err := os.MkdirAll(c.RP(LogDir), 0o755); err != nil {
		fmt.Fprintf(c.Stderr, "note: no run log (%v)\n", err)
		return func(int) {}
	}
	name := LogDir + "/bootstrap-" + c.Now().UTC().Format("20060102-150405") + ".log"
	f, err := os.OpenFile(c.RP(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintf(c.Stderr, "note: no run log (%v)\n", err)
		return func(int) {}
	}
	host, _ := os.Hostname()
	var opts []string
	for _, k := range []string{"role", "primary", "ssh-user", "ssh-identity", "window"} {
		if v := a.Str(k); v != "" {
			opts = append(opts, "--"+k+" "+v)
		}
	}
	if a.Str("join") != "" {
		opts = append(opts, "--join dmzpair1.<redacted>")
	}
	for _, k := range []string{"new-token", "rotate", "no-takeover", "rename-links", "replace-keys", "yes"} {
		if a.Bool(k) {
			opts = append(opts, "--"+k)
		}
	}
	fmt.Fprintf(f, "# dmzctl bootstrap %s\n# dmzd %s on %s, %s UTC, SUDO_USER=%s\n", strings.Join(opts, " "), version.Version, host,
		c.Now().UTC().Format("2006-01-02 15:04:05"), c.Env("SUDO_USER"))
	lr := &lineRedactor{w: f}
	out, errw := c.Stdout, c.Stderr
	c.Stdout, c.Stderr = io.MultiWriter(lr, out), io.MultiWriter(lr, errw)
	fmt.Fprintf(errw, "log: %s\n", name)
	return func(rc int) {
		lr.flush()
		fmt.Fprintf(f, "# exit %d at %s UTC\n", rc, c.Now().UTC().Format("2006-01-02 15:04:05"))
		_ = f.Close()
		c.Stdout, c.Stderr = out, errw
	}
}
