// SPDX-License-Identifier: GPL-2.0-only

// Package remotecmd is `dmzctl --host [user@]host` (Q-REMOTE-1): the API-backed commands run against the dmzd of another machine through
// `ssh host dmzd proxy`; the scope is the one the key's authorized_keys line grants. Everything else needs the local machine and says so.
package remotecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/remote"
)

func init() {
	cli.RemoteHook = Run
	core := map[string]bool{} // a name the core already has is that command, not a stub: `confirm` is R-APPLY-53's
	for _, c := range cli.CoreCommands() {
		core[c.Name] = true
	}
	for _, n := range []struct{ name, help string }{
		{"config", "print the config of the remote dmzd (needs --host)"},
		{"plan", "show the change plan of the config against the host (needs --host)"},
		{"confirm", "confirm a pending apply (needs --host)"},
		{"rollback", "roll back a pending apply (needs --host)"},
	} {
		name := n.name
		if core[name] {
			continue
		}
		cli.Register(&cli.Spec{Name: name, Help: n.help, Run: func(c *cli.Ctx, _ *cli.Args) int {
			return c.Failf("%s works through the API of a remote dmzd: use --host [user@]host (docs/REMOTE.md); on the box, run dmzctl apply", name)
		}})
	}
}

// local-only commands need files, root or the local system.
var localOnly = map[string]bool{"secret": true, "migrate": true, "diagram": true, "features": true, "setup": true, "bootstrap": true, "monitor": true, "expire": true, "conn": true, "dns": true,
	"dhcp": true, "addr": true, "fw": true, "ha": true, "ipv6": true, "vpn": true, "routing": true, "host": true, "net": true}

const apiTimeout = 5 * time.Minute

// Run runs one command remotely.
func Run(c *cli.Ctx, host string, spec *cli.Spec, a *cli.Args) int {
	if len(a.Path) < 2 {
		return c.Failf("--host needs a command (validate, plan, apply, confirm, rollback, status, doctor, config)")
	}
	cmd := a.Path[1]
	cl := &remote.Client{Host: host, Identity: pick(a.Str("remote_identity"), c.Env("DMZCTL_IDENTITY"))}
	ctx, cancel := context.WithTimeout(c.Ctx, apiTimeout)
	defer cancel()
	call := func(method, path, ctype string, body []byte) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, "http://dmzd"+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := cl.HTTP().Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, remote.MaxResponse))
		return resp.StatusCode, b, err
	}
	doc := func() ([]byte, bool, error) { // the local config named with -c, else the remote's own
		if p := a.Str("config"); p != "" {
			b, err := os.ReadFile(p)
			return b, true, err
		}
		return nil, false, nil
	}
	show := func(code int, b []byte, err error) int {
		if err != nil {
			return c.Fail(err)
		}
		c.Stdout.Write(pretty(b)) //nolint:errcheck
		if code/100 != 2 {
			return c.Failf("the remote dmzd answered %d", code)
		}
		return 0
	}
	switch {
	case localOnly[cmd]:
		return c.Failf("%s works on this machine's files or system and has no remote form; run it on the box (ssh it, or drop --host)", cmd)
	case cmd == "status":
		return show(call("GET", "/v1/status", "", nil))
	case cmd == "converged": // R-API-9: the exit status says it, as locally
		code, b, err := call("GET", "/v1/status/converged", "", nil)
		if err != nil {
			return c.Fail(err)
		}
		if code != http.StatusOK {
			return c.Failf("the remote dmzd answered %d", code)
		}
		return cli.PrintConverged(c, b)
	case cmd == "doctor":
		return show(call("GET", "/v1/doctor", "", nil))
	case cmd == "confirm":
		return show(call("POST", "/v1/confirm", "application/json", []byte(`{}`)))
	case cmd == "rollback":
		return show(call("POST", "/v1/rollback", "application/json", []byte(`{}`)))
	case cmd == "validate" || cmd == "plan" || cmd == "apply":
		b, have, err := doc()
		if err != nil {
			return c.Fail(err)
		}
		if f := a.Str("file"); cmd == "validate" && f != "" {
			if b, err = os.ReadFile(f); err != nil {
				return c.Fail(err)
			}
			have = true
		}
		switch cmd {
		case "validate":
			if !have { // the remote's own config
				code, cfg, err := call("GET", "/v1/config", "", nil)
				if err != nil || code != 200 {
					return show(code, cfg, err)
				}
				b = cfg
			}
			code, out, err := call("POST", "/v1/validate", "application/yaml", b)
			rc := show(code, out, err)
			var v struct{ Valid bool }
			if rc == 0 && json.Unmarshal(out, &v) == nil && !v.Valid {
				return 1
			}
			return rc
		case "plan":
			return show(call("POST", "/v1/plan", "application/yaml", b))
		}
		if a.Bool("check") { // apply --check changes nothing: it is the plan
			return show(call("POST", "/v1/plan", "application/yaml", b))
		}
		req, _ := json.Marshal(map[string]any{"document": string(b)})
		fmt.Fprintln(c.Stderr, "applying with the rollback timer: confirm it with `dmzctl --host "+host+" confirm`")
		return show(call("POST", "/v1/apply", "application/json", req))
	case cmd == "config":
		code, b, err := call("GET", "/v1/config", "", nil)
		if err != nil {
			return c.Fail(err)
		}
		c.Stdout.Write(b) //nolint:errcheck
		if code/100 != 2 {
			return c.Failf("the remote dmzd answered %d", code)
		}
		return 0
	}
	return c.Failf("%s has no remote form yet; run it on the box (ssh it, or drop --host)", cmd)
}

func pick(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// pretty indents JSON; anything else is shown as it came.
func pretty(b []byte) []byte {
	var out bytes.Buffer
	if json.Indent(&out, bytes.TrimSpace(b), "", "  ") == nil {
		out.WriteByte('\n')
		return out.Bytes()
	}
	if !strings.HasSuffix(string(b), "\n") {
		b = append(b, '\n')
	}
	return b
}
