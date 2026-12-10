// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// DefaultSocket is the daemon's management socket (`dmzd serve`).
const DefaultSocket = "/run/dmz/dmzd.sock"

// daemonConfig is the config file the daemon serves (`dmzd serve --config`, default config.DefaultPath); a variable so that a test can point it at a scratch file.
var daemonConfig = config.DefaultPath

// daemonApply is the part of the daemon's answer to POST /v1/apply that the CLI prints.
type daemonApply struct {
	Pending *struct {
		ID       string    `json:"id"`
		Deadline time.Time `json:"deadline"`
	} `json:"pending"`
	Report *struct {
		Changes  []string `json:"changes"`
		NonFatal []string `json:"non_fatal"`
	} `json:"report"`
	Error  string   `json:"error"`
	Errors []string `json:"errors"`
}

// daemon is a client of the daemon's unix socket.
type daemon struct {
	hc *http.Client
}

// dialDaemon returns a client when the daemon answers on the socket (Q-APPLY-10, R-APPLY-49), nil when there is none to talk to.
func dialDaemon(c *Ctx) *daemon {
	sock := c.Socket
	if sock == "" {
		return nil
	}
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return nil
	}
	_ = conn.Close()
	return &daemon{hc: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", sock)
	}}}}
}

// CallDaemon sends one request to the daemon on its root socket (no token: the socket is root-only, api/auth.go) and returns the status and the body; a
// POST carries body as JSON. It fails when nothing answers on the socket.
func CallDaemon(c *Ctx, method, path string, body any) (int, []byte, error) {
	d := dialDaemon(c)
	if d == nil {
		return 0, nil, Errorf("the daemon is not running (nothing answers on its socket %s): start dmzd.service", c.Socket)
	}
	if method == http.MethodGet {
		return d.get(c.Ctx, path)
	}
	return d.post(c.Ctx, path, body)
}

func (d *daemon) post(ctx context.Context, path string, body any) (int, []byte, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://dmzd"+path, bytes.NewReader(b))
	resp, err := d.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, out, err
}

func (d *daemon) get(ctx context.Context, path string) (int, []byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://dmzd"+path, nil)
	resp, err := d.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, out, err
}

// viaDaemon reports whether a plain apply or edit goes through the daemon (R-APPLY-49, Q-APPLY-10 option A): the daemon runs, nothing selects the
// in-process engine (a scratch root, --check, --tags, -e or $DMZ_APPLY_VARS, --force-network), and the config is the daemon's own file.
//
// A box with the daemon's socket file runs the daemon, so a socket that does not answer is tried again for daemonDialWait (a daemon that is starting or
// busy) and is then an error, never a silent in-process apply without a rollback window (rig-fed run 1285, report-103). No socket file: no daemon, nil.
func viaDaemon(c *Ctx, path string, o ApplyOpts) (*daemon, error) {
	if c.Root() != "" || o.Check || len(o.Tags) > 0 || o.ForceNetwork || len(o.Vars) > 0 || c.Env("DMZ_APPLY_VARS") != "" {
		return nil, nil
	}
	if !daemonServes(path) {
		return nil, nil
	}
	if c.Socket == "" {
		return nil, nil
	}
	if _, err := os.Stat(c.Socket); err != nil {
		return nil, nil // no daemon on this box (R-APPLY-49 gap: the in-process engine)
	}
	end := time.Now().Add(daemonDialWait)
	for {
		if d := dialDaemon(c); d != nil {
			return d, nil
		}
		if time.Now().After(end) {
			return nil, Errorf("the daemon's socket %s is there but nothing answers on it: not applying in-process, which has no rollback window (R-APPLY-49). "+
				"Start the daemon (systemctl restart dmzd) and apply again; on a box without the daemon remove the stale socket first", c.Socket)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// daemonDialWait is how long viaDaemon tries a socket that does not answer at once; a variable for the tests.
var daemonDialWait = 5 * time.Second

// daemonServes is whether the daemon serves the configuration at path: the one it was started with, or (R-CFG-58) the dmzd.yml of the same directory, which
// is the configuration of a box with the two files. A bed run (V8) found that comparing only with the legacy gateway.yml sent every apply of a split box
// in-process, with no rollback timer.
func daemonServes(path string) bool {
	return path == daemonConfig || path == filepath.Join(filepath.Dir(daemonConfig), config.MainFile)
}

// ApplyThroughDaemon sends the document to the daemon's apply, which snapshots, arms the rollback timer and waits for the confirm (R-APPLY-52). save asks
// the daemon to write the document to its config path when the apply is confirmed, so that a rolled-back change leaves the file as it was (Q-DNS-9).
// confirmNow confirms at once. It returns the exit status.
func ApplyThroughDaemon(c *Ctx, d *daemon, doc string, save bool, o ApplyOpts) int {
	window := o.WindowMinutes
	if !o.Check { // R-APPLY-64: the daemon installs no package; this command does, in the admin's own session, before it hands the apply over
		if err := preinstallPackages(c, doc, o); err != nil {
			return c.Fail(err)
		}
	}
	hash, ok := warnBeforeApply(c, d, doc, o)
	if !ok {
		return 1
	}
	st, body, err := d.post(c.Ctx, "/v1/apply", map[string]any{"document": doc, "save": save, "window_minutes": window, "hash": hash,
		"node_writable": save && o.NodeWritable}) // R-CFG-60, Q-CFG-14: node.yml is written at the confirm, so a rollback leaves it as it was
	if err != nil {
		return c.Failf("the daemon did not answer: %v", err)
	}
	var r daemonApply
	_ = json.Unmarshal(body, &r)
	if st != http.StatusOK {
		if len(r.Errors) > 0 {
			fmt.Fprintf(c.Stderr, "%s: the configuration is invalid:\n", c.Prog)
			for _, e := range r.Errors {
				fmt.Fprintf(c.Stderr, "  - %s\n", e)
			}
			return 1
		}
		if r.Error == "" {
			r.Error = fmt.Sprintf("the daemon answered %d", st)
		}
		return c.Failf("%s", r.Error)
	}
	n := 0
	if r.Report != nil {
		n = len(r.Report.Changes)
		for _, ch := range r.Report.Changes {
			fmt.Fprintln(c.Stdout, ch)
		}
		for _, nf := range r.Report.NonFatal { // R-NET-13: reported, never fatal
			fmt.Fprintln(c.Stderr, nf)
		}
	}
	fmt.Fprintf(c.Stdout, "localhost                  : ok=%d    changed=%d    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0\n", n+1, n)
	if r.Pending == nil {
		return 0
	}
	if o.Keep && !o.ConfirmNow && StdinIsTerminal(c) {
		return keepOrRollback(c, d, r.Pending.ID, r.Pending.Deadline)
	}
	if !o.ConfirmNow {
		fmt.Fprintf(c.Stdout, "applied through the daemon; it rolls back at %s unless confirmed: dmzctl confirm\n", r.Pending.Deadline.Local().Format("15:04:05"))
		return 0
	}
	return confirmID(c, d, r.Pending.ID)
}

// StdinIsTerminal reports whether the command can ask its user a question; tests replace it.
var StdinIsTerminal = func(c *Ctx) bool {
	f, ok := c.Stdin.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// warnBeforeApply plans first and shows the plan's warning before anything changes (R-SW-46, Q-HA-35: "we should strongly warn about the consequences and
// the interruption before applying"). At a terminal it asks for "yes"; --confirm-now and scripts (no terminal) get the warning and go on. The plan's hash
// goes with the apply, so the daemon refuses if the host changed in between (a pivot moved the shared WAN, R-APPLY-51). It returns the hash ("" when
// there is nothing to warn about) and false when the user declined.
func warnBeforeApply(c *Ctx, d *daemon, doc string, o ApplyOpts) (string, bool) {
	st, body, err := d.postRaw(c.Ctx, "/v1/plan", []byte(doc))
	if err != nil || st != http.StatusOK {
		return "", true // the apply itself reports what is wrong
	}
	var cp struct {
		Hash    string `json:"hash"`
		Warning string `json:"warning"`
	}
	if json.Unmarshal(body, &cp) != nil || cp.Warning == "" {
		return "", true
	}
	fmt.Fprintf(c.Stderr, "\n%s\n\n", cp.Warning)
	if o.ConfirmNow || !StdinIsTerminal(c) {
		fmt.Fprintln(c.Stderr, "applying (not asked: --confirm-now or no terminal)")
		return cp.Hash, true
	}
	fmt.Fprint(c.Stderr, "Type yes to apply now: ")
	line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		fmt.Fprintln(c.Stderr, "not applied: nothing was changed")
		return "", false
	}
	return cp.Hash, true
}

func (d *daemon) postRaw(ctx context.Context, path string, b []byte) (int, []byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://dmzd"+path, bytes.NewReader(b))
	resp, err := d.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, out, err
}

func confirmID(c *Ctx, d *daemon, id string) int {
	st, body, err := d.post(c.Ctx, "/v1/confirm", map[string]string{"id": id})
	if err != nil {
		return c.Failf("the daemon did not answer: %v", err)
	}
	if st != http.StatusOK {
		var r daemonApply
		_ = json.Unmarshal(body, &r)
		return c.Failf("confirm: %s", r.Error)
	}
	c.Println("confirmed")
	return 0
}

// runConverged is `dmzctl converged` (R-API-9): one readiness check of the daemon, no waiting. Exit 0 when converged, 1 when not (the reasons are printed), so that
// a script can poll it: `until dmzctl converged; do sleep 2; done`.
func runConverged(c *Ctx, a *Args) int {
	d := dialDaemon(c)
	if d == nil {
		return c.Failf("the daemon is not running: it alone can say whether the node has converged")
	}
	st, body, err := d.get(c.Ctx, "/v1/status/converged")
	if err != nil || st != http.StatusOK {
		return c.Failf("cannot read the daemon's readiness")
	}
	return PrintConverged(c, body)
}

// PrintConverged prints a /v1/status/converged answer and returns the exit status: 0 converged, 1 not converged or a body that does not parse.
func PrintConverged(c *Ctx, body []byte) int {
	var r struct {
		Converged bool     `json:"converged"`
		Reasons   []string `json:"reasons"`
		HA        string   `json:"ha"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return c.Failf("the readiness answer does not parse: %v", err)
	}
	if r.Converged {
		if r.HA != "" {
			c.Printf("converged (HA %s)\n", r.HA)
		} else {
			c.Println("converged")
		}
		return 0
	}
	c.Println("not converged:")
	for _, why := range r.Reasons {
		c.Println("  " + why)
	}
	return 1
}

// runConfirm is `dmzctl confirm`: it confirms the apply that waits (R-APPLY-53).
func runConfirm(c *Ctx, a *Args) int {
	d := dialDaemon(c)
	if d == nil {
		return c.Failf("the daemon is not running: there is nothing to confirm (an in-process apply has no rollback timer)")
	}
	st, body, err := d.get(c.Ctx, "/v1/status")
	if err != nil || st != http.StatusOK {
		return c.Failf("cannot read the daemon's status")
	}
	var s struct {
		Pending *struct {
			ID string `json:"id"`
		} `json:"pending"`
	}
	_ = json.Unmarshal(body, &s)
	if s.Pending == nil {
		return c.Failf("no apply is waiting for a confirm")
	}
	return confirmID(c, d, s.Pending.ID)
}

// keepOrRollback is the question of the change cycle (R-CLI-91): "Keep this change?" on the terminal until the rollback deadline. y confirms, n rolls
// back at once, no answer leaves the decision to the daemon's timer, which rolls back at the deadline.
func keepOrRollback(c *Ctx, d *daemon, id string, deadline time.Time) int {
	fmt.Fprintf(c.Stderr, "Applied. Keep this change? It rolls back at %s unless kept. [y/N] ", deadline.Local().Format("15:04:05"))
	ans := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		ans <- strings.ToLower(strings.TrimSpace(line))
	}()
	wait := time.Until(deadline)
	if c.Now != nil {
		wait = deadline.Sub(c.Now())
	}
	select {
	case a := <-ans:
		if a == "y" || a == "yes" {
			return confirmID(c, d, id)
		}
		if rc := rollbackNow(c, d); rc != 0 {
			return rc
		}
		return 1 // not kept: the change did not stay, so a script sees a failure
	case <-time.After(wait):
		fmt.Fprintln(c.Stderr)
		return c.Failf("no answer before %s: the change is rolled back (dmzctl change keep within the window keeps it)", deadline.Local().Format("15:04:05"))
	case <-c.Ctx.Done():
		return c.Failf("interrupted: the change rolls back at %s unless kept (dmzctl change keep)", deadline.Local().Format("15:04:05"))
	}
}

func rollbackNow(c *Ctx, d *daemon) int {
	st, body, err := d.post(c.Ctx, "/v1/rollback", map[string]any{})
	if err != nil {
		return c.Failf("the daemon did not answer: %v", err)
	}
	if st != http.StatusOK {
		var r daemonApply
		_ = json.Unmarshal(body, &r)
		return c.Failf("rollback: %s", r.Error)
	}
	c.Println("rolled back: the change is undone")
	return 0
}

// ConfirmPending is `dmzctl confirm` and `dmzctl change keep`: confirm the apply that waits.
func ConfirmPending(c *Ctx, a *Args) int { return runConfirm(c, a) }

// RollbackPending rolls back the apply that waits for its confirm, now (`dmzctl undo`, R-CLI-92). It returns 0 when it did, and ok=false
// when nothing waits (the caller goes on to the last good point).
func RollbackPending(c *Ctx) (rc int, pending bool) {
	d := dialDaemon(c)
	if d == nil {
		return 0, false
	}
	st, body, err := d.get(c.Ctx, "/v1/status")
	if err != nil || st != http.StatusOK {
		return c.Failf("cannot read the daemon's status"), true
	}
	var s struct {
		Pending *struct {
			ID string `json:"id"`
		} `json:"pending"`
	}
	_ = json.Unmarshal(body, &s)
	if s.Pending == nil {
		return 0, false
	}
	return rollbackNow(c, d), true
}
