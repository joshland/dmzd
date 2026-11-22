// SPDX-License-Identifier: GPL-2.0-only

package remotecmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
)

const remoteValue = "Rm-t3st-V4lue-77"

// fakeSSH puts an ssh on PATH that records the request it gets in the returned file and answers with status and body.
func fakeSSH(t *testing.T, status int, body string) string {
	t.Helper()
	dir := t.TempDir()
	req := filepath.Join(dir, "request.txt")
	// The script reads the whole request (the headers up to the blank line, then Content-Length bytes) BEFORE it answers: answering first (the
	// request read in the background) made the HTTP client see a response on an idle channel under load ("Unsolicited response received").
	script := fmt.Sprintf(`#!/bin/sh
req=%q
cl=0
: > "$req"
cr=$(printf '\r')
while IFS= read -r line; do
  printf '%%s\n' "$line" >> "$req"
  [ "$line" = "$cr" ] && break
  [ -z "$line" ] && break
  case "$line" in [Cc]ontent-[Ll]ength:*) cl=$(printf '%%s' "${line#*:}" | tr -d ' \r') ;; esac
done
if [ "$cl" -gt 0 ] 2>/dev/null; then head -c "$cl" >> "$req"; fi
printf 'HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%%s' '%s'
`, req, status, len(body), body)
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return req
}

func waitFor(t *testing.T, path, want string) string {
	t.Helper()
	var b []byte
	for i := 0; i < 100; i++ {
		b, _ = os.ReadFile(path)
		if strings.Contains(string(b), want) {
			return string(b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the request never held %q: %q", want, b)
	return ""
}

// terminalCtx is a context whose stdin and stdout are files that the (replaced) terminal check accepts, and whose hidden read returns the value twice.
func terminalCtx(t *testing.T, value string) (*cli.Ctx, *bytes.Buffer, string) {
	t.Helper()
	oldTerm, oldRead := secret.IsTerminal, secret.ReadHidden
	t.Cleanup(func() { secret.IsTerminal, secret.ReadHidden = oldTerm, oldRead })
	secret.IsTerminal = func(*os.File) bool { return true }
	secret.ReadHidden = func(*os.File) (string, error) { return value, nil }
	var e bytes.Buffer
	c := ctx(&bytes.Buffer{}, &e)
	in, _ := os.Open(os.DevNull)
	out, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); out.Close() })
	c.Stdin, c.Stdout = in, out
	return c, &e, out.Name()
}

// TestSecretSet_RAI8_SendsTheValueAndPrintsNone : `dmzctl --host H secret set KEY` reads the value on the terminal and sends it with PUT /v1/secrets/KEY; neither the
// output nor the error text shows it, and a refusal shows the daemon's error text only.
func TestSecretSet_RAI8_SendsTheValueAndPrintsNone(t *testing.T) {
	req := fakeSSH(t, 200, `{"path":"/etc/dmz/ha/vrrp.secret","replaced":false,"set":true}`)
	c, errb, outFile := terminalCtx(t, remoteValue)
	code := cli.Execute(c, cli.Root("dmzctl"), []string{"--host", "fw", "secret", "set", "ha.auth_pass_file", "--force"})
	if code != 0 {
		t.Fatalf("exit %d err %q", code, errb.String())
	}
	got := waitFor(t, req, `"force":true`)
	if !strings.HasPrefix(got, "PUT /v1/secrets/ha.auth_pass_file ") || !strings.Contains(got, `"value":"`+remoteValue+`"`) {
		t.Errorf("request: %q", got)
	}
	out, _ := os.ReadFile(outFile)
	if strings.Contains(string(out), remoteValue) || strings.Contains(errb.String(), remoteValue) {
		t.Errorf("the value is on the screen: %q %q", out, errb.String())
	}
	if !strings.Contains(string(out), "set /etc/dmz/ha/vrrp.secret on the remote") {
		t.Errorf("output %q", out)
	}

	// a refusal: the daemon's error text, never the body
	fakeSSH(t, 409, `{"error":"ha.auth_pass_file: a value is already set; nothing changed (force replaces it)"}`)
	c, errb, _ = terminalCtx(t, remoteValue)
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"--host", "fw", "secret", "set", "ha.auth_pass_file"}); code != 1 ||
		!strings.Contains(errb.String(), "409") || !strings.Contains(errb.String(), "already set") || strings.Contains(errb.String(), remoteValue) {
		t.Errorf("409: exit %d err %q", code, errb.String())
	}
}

// TestSecretSet_RAI8_NeedsATerminal : without a terminal nothing is sent.
func TestSecretSet_RAI8_NeedsATerminal(t *testing.T) {
	req := fakeSSH(t, 200, `{}`)
	var o, e bytes.Buffer
	c := ctx(&o, &e)
	c.Stdin = strings.NewReader(remoteValue + "\n" + remoteValue + "\n")
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"--host", "fw", "secret", "set", "ha.auth_pass_file"}); code != 1 || !strings.Contains(e.String(), "terminal") {
		t.Errorf("exit %d err %q", code, e.String())
	}
	if b, _ := os.ReadFile(req); len(b) != 0 {
		t.Errorf("a request was sent without a terminal: %q", b)
	}
}

// TestSecretCheck_RAI8_RemotePresence : `dmzctl --host H secret check` prints the presence answer of the remote and exits 1 when a secret is not in place.
func TestSecretCheck_RAI8_RemotePresence(t *testing.T) {
	req := fakeSSH(t, 200, `{"secrets":[{"key":"ha.auth_pass_file","path":"/etc/dmz/ha/vrrp.secret","kind":"hex","purpose":"VRRP","set":true,"status":"ok","size_class":"short","mtime":"2026-11-19T10:00:00Z"},`+
		`{"key":"ha.sync_key_file","path":"/etc/dmz/ha/sync.key","kind":"hex","purpose":"sync","set":false,"status":"missing","size_class":"none"}]}`)
	var o, e bytes.Buffer
	c := ctx(&o, &e)
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"--host", "fw", "secret", "check"}); code != 1 {
		t.Fatalf("exit %d err %q", code, e.String())
	}
	waitFor(t, req, "GET /v1/secrets ")
	for _, want := range []string{"OK", "MISSING", "ha.sync_key_file", "set=false", "set=true"} {
		if !strings.Contains(o.String(), want) {
			t.Errorf("lacks %q:\n%s", want, o.String())
		}
	}
}
