// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

var testNow = time.Unix(1_900_000_000, 0)

func genkey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// env is a scratch DMZ_ROOT with a copy of an example config, the server keys of its tunnels and a fake runner.
type env struct {
	t         *testing.T
	root, cfg string
	r         *apply.FakeRunner
	stdin     string
	tty       bool
	keys      map[string]string
	out, err  bytes.Buffer
}

func newEnv(t *testing.T, example string) *env {
	t.Helper()
	root := t.TempDir()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", example))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, root: root, cfg: filepath.Join(root, "gateway.yml"), r: &apply.FakeRunner{}, keys: map[string]string{}}
	if err := os.WriteFile(e.cfg, src, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tn := range []string{"wgr0", "branch1", "wg0"} {
		d := filepath.Join(root, "etc/dmz/wg", tn)
		os.MkdirAll(d, 0o700)
		k := genkey(t)
		e.keys[tn] = k
		os.WriteFile(filepath.Join(d, "private.key"), []byte(genkey(t)+"\n"), 0o600)
		os.WriteFile(filepath.Join(d, "public.key"), []byte(k+"\n"), 0o644)
	}
	os.MkdirAll(filepath.Join(root, "etc/dmz/ha"), 0o700)
	os.WriteFile(filepath.Join(root, "etc/dmz/ha/vrrp.secret"), []byte("secret\n"), 0o600)
	oldTTY := isTerminal
	isTerminal = func(io.Reader) bool { return e.tty }
	t.Cleanup(func() { isTerminal = oldTTY })
	return e
}

func (e *env) ctx() *cli.Ctx {
	e.out.Reset()
	e.err.Reset()
	return &cli.Ctx{Prog: "dmzctl", Stdout: &e.out, Stderr: &e.err, Stdin: strings.NewReader(e.stdin), Runner: e.r,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return e.root
			}
			return ""
		}, Now: func() time.Time { return testNow }, Ctx: context.Background()}
}

func (e *env) run(args ...string) (int, string, string) {
	c := e.ctx()
	rc := cli.Execute(c, cli.Root("dmzctl"), append([]string{"-c", e.cfg}, args...))
	return rc, e.out.String(), e.err.String()
}

func (e *env) ok(args ...string) string {
	e.t.Helper()
	rc, out, err := e.run(args...)
	if rc != 0 {
		e.t.Fatalf("%v: rc=%d\n%s\n%s", args, rc, out, err)
	}
	return out
}

func (e *env) bad(msg string, args ...string) {
	e.t.Helper()
	rc, out, err := e.run(args...)
	if rc == 0 || !strings.Contains(out+err, msg) {
		e.t.Fatalf("%v: rc=%d want %q in\n%s\n%s", args, rc, msg, out, err)
	}
}

func (e *env) doc() *config.Map {
	e.t.Helper()
	cfg, err := cli.LoadConfig(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return cfg
}

func (e *env) valid() {
	e.t.Helper()
	if errs := validate.Validate(e.doc()); len(errs) > 0 {
		e.t.Fatalf("config invalid: %v", errs)
	}
}

func (e *env) model() *model.Model {
	e.t.Helper()
	m, err := model.Resolve(e.doc())
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

func has(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, x := range subs {
		if !strings.Contains(s, x) {
			t.Errorf("missing %q in\n%s", x, s)
		}
	}
}

func rx(t *testing.T, s, pat string) {
	t.Helper()
	if !regexp.MustCompile(pat).MatchString(s) {
		t.Errorf("no match for %q in\n%s", pat, s)
	}
}

func (e *env) peerKeys() map[string]string {
	k := map[string]string{}
	for _, t := range e.model().Tunnels() {
		for _, p := range t.Peers {
			k[p.Name] = p.PublicKey
		}
	}
	return k
}

func (e *env) tunnelRaw(name string) *config.Map {
	f := findTunnel(e.doc(), name)
	if f == nil {
		return nil
	}
	return f.t
}

func peerNames(t *config.Map) []string {
	var n []string
	for _, p := range glist(gget(t, "peers")) {
		n = append(n, gstr(gmap(p), "name"))
	}
	return n
}

func okRes(out string) apply.Result { return apply.Result{Stdout: out} }

var _ = enrol.BasePort

func cliDump(doc any) (string, error) { return cli.Dump(doc) }

func sprint(v any) string { return fmt.Sprint(v) }
