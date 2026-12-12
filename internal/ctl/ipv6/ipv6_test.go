// SPDX-License-Identifier: GPL-2.0-only

package ipv6

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

type env struct {
	t        *testing.T
	root     string
	cfg      string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
}

func newEnv(t *testing.T, example string) *env {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", example))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, root: root, cfg: cfg, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": e.cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: time.Now, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"ipv6", "tunnel"}, args...))
}

type call struct{ url, user, pass string }

// setup makes the secret file and points the config at it.
func setup(t *testing.T, example string) (*env, *[]call, *string) {
	e := newEnv(t, example)
	secret := filepath.Join(e.root, "etc/dmz/he/update.secret")
	os.MkdirAll(filepath.Dir(secret), 0o700)
	os.WriteFile(secret, []byte("s3cr3t-key\nsecond\n"), 0o600)
	b, _ := os.ReadFile(e.cfg)
	text := string(b)
	re := regexp.MustCompile(`password_file: *[^,}\n]+`)
	if !re.MatchString(text) {
		t.Fatalf("no password_file in %s", example)
	}
	// keep the path below DMZ_ROOT: readSecret opens DMZ_ROOT + path
	text = re.ReplaceAllString(text, "password_file: /etc/dmz/he/update.secret")
	os.WriteFile(e.cfg, []byte(text), 0o644)
	var calls []call
	answer := "good 198.51.100.7"
	old := Fetch
	Fetch = func(url, user, pass string) (string, error) {
		calls = append(calls, call{url, user, pass})
		if strings.HasPrefix(answer, "ERR:") {
			return "", cli.Errorf("%s", answer[4:])
		}
		return answer, nil
	}
	t.Cleanup(func() { Fetch = old })
	return e, &calls, &answer
}

func ipRunner(e *env, ip, local string) {
	e.run.On(`^ip -j -4 addr show dev wan0$`, apply.Result{Stdout: `[{"addr_info": [{"scope": "global", "local": "` + ip + `"}]}]`})
	e.run.On(`^ip -d -j link show dev he-wan0$`, apply.Result{Stdout: `[{"operstate": "UNKNOWN", "linkinfo": {"info_data": {"local": "` + local + `", "remote": "198.51.100.30", "ttl": 255}}}]`})
}

func readStateT(t *testing.T, e *env) map[string]any {
	var m map[string]any
	b, err := os.ReadFile(filepath.Join(e.root, "var/lib/dmz/he-update.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// R-HE-6: update calls the broker once, repoints the tunnel, records state, never leaks the key.
func TestUpdate_RHE6(t *testing.T) {
	e, calls, _ := setup(t, "gateway-6in4.yml")
	ipRunner(e, "198.51.100.7", "any")
	e.run.Default = apply.Result{}
	if rc := e.ctl("update"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if len(*calls) != 1 || (*calls)[0] != (call{"https://ipv4.tunnelbroker.net/nic/update?hostname=123456", "heuser", "s3cr3t-key"}) {
		t.Errorf("calls %+v", *calls)
	}
	if e.out.String() != "198.51.100.7: good 198.51.100.7\n" {
		t.Errorf("stdout %q", e.out)
	}
	if got := e.run.Ran("ip tunnel change"); len(got) != 1 || got[0] != "ip tunnel change he-wan0 local 198.51.100.7" {
		t.Errorf("repoint %v", got)
	}
	st := readStateT(t, e)
	if st["ip"] != "198.51.100.7" || st["ok"] != true || st["when"] == nil {
		t.Errorf("state %v", st)
	}
	if strings.Contains(e.out.String()+e.err.String()+e.read("var/lib/dmz/he-update.json"), "s3cr3t") {
		t.Error("secret leaked")
	}
}

func (e *env) read(rel string) string {
	b, _ := os.ReadFile(filepath.Join(e.root, rel))
	return string(b)
}

// R-HE-6: --if-changed skips an unchanged address and retries after a failure.
// R-SEC-12: a broker answer with a terminal escape is stored escaped and clipped.
func TestUpdateIfChanged_RHE6(t *testing.T) {
	e, calls, answer := setup(t, "gateway-6in4.yml")
	ipRunner(e, "198.51.100.7", "198.51.100.7")
	e.ctl("update")
	*calls = nil
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(*calls) != 0 || e.out.String() != "unchanged (198.51.100.7), last update good 198.51.100.7\n" {
		t.Errorf("rc %d calls %v %q", rc, *calls, e.out)
	}
	ipRunner(e, "198.51.100.99", "198.51.100.7")
	e.ctl("update", "--if-changed")
	if len(*calls) != 1 {
		t.Errorf("a new address is reported: %v", *calls)
	}
	// a failed update is retried even with --if-changed
	*answer = "badauth"
	ipRunner(e, "198.51.100.5", "198.51.100.5")
	if rc := e.ctl("update"); rc != 1 || e.err.String() != "198.51.100.5: the broker did not accept the update: badauth\n" || e.out.String() != "" {
		t.Errorf("rc %d %q %q", rc, e.out, e.err)
	}
	*answer = "good"
	*calls = nil
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(*calls) != 1 {
		t.Errorf("rc %d calls %v", rc, *calls)
	}
	*answer = "ERR:the broker answered HTTP 401"
	e.ctl("update")
	if st := readStateT(t, e); st["ok"] != false || st["result"] != "the broker answered HTTP 401" {
		t.Errorf("%v", st)
	}
	*answer = "good \x1b[31m" + strings.Repeat("x", 100)
	e.ctl("update")
	if r := readStateT(t, e)["result"].(string); len(r) != 80 || !strings.HasPrefix(r, `good \x1b[31m`) {
		t.Errorf("result %q", r)
	}
}

// R-HE-6, R-HE-5: under HA only the MASTER updates the broker, with myip=<WAN VIP>.
// TestUpdateHA: on an HA node that is not MASTER, update prints the broker notice on stdout (exit 0) and calls nothing.
// R-CLI-27
func TestUpdateHA_RHE6(t *testing.T) {
	for _, st := range []string{"BACKUP", "FAULT", "STOP", ""} {
		e, calls, _ := setup(t, "gateway-ha-6in4.yml")
		ipRunner(e, "203.0.113.1", "203.0.113.3")
		if st != "" {
			os.MkdirAll(filepath.Join(e.root, "run/dmz"), 0o755)
			os.WriteFile(filepath.Join(e.root, "run/dmz/ha.state"), []byte(st+"\n"), 0o644)
		}
		show := st
		if st == "" {
			show = "unknown"
		}
		if rc := e.ctl("update"); rc != 0 || len(*calls) != 0 ||
			e.out.String() != "this node is not the HA master (state "+show+"); the broker is updated by the master only\n" {
			t.Errorf("%s: rc %d %q", st, rc, e.out)
		}
		if _, err := os.Stat(filepath.Join(e.root, "var/lib/dmz/he-update.json")); err == nil {
			t.Error("state written")
		}
	}
	e, calls, _ := setup(t, "gateway-ha-6in4.yml")
	ipRunner(e, "203.0.113.1", "203.0.113.3")
	os.MkdirAll(filepath.Join(e.root, "run/dmz"), 0o755)
	os.WriteFile(filepath.Join(e.root, "run/dmz/ha.state"), []byte("MASTER\n"), 0o644)
	if rc := e.ctl("update"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	if (*calls)[0].url != "https://ipv4.tunnelbroker.net/nic/update?hostname=123456&myip=203.0.113.3" {
		t.Errorf("url %s", (*calls)[0].url)
	}
	if readStateT(t, e)["ip"] != "203.0.113.3" || len(e.run.Ran("ip tunnel change")) != 0 {
		t.Error("the HA update repointed the tunnel or recorded a node address")
	}
}

// R-HE-6, R-SEC-16: the password file is refused when open-through-symlink, mode 0644 or empty, naming the file.
// TestUpdateErrors: without a 6in4 tunnel the command fails with the stated message.
// R-CLI-27
func TestUpdateErrors_RHE6(t *testing.T) {
	e, _, _ := setup(t, "gateway-6in4.yml")
	ipRunner(e, "198.51.100.7", "any")
	secret := filepath.Join(e.root, "etc/dmz/he/update.secret")
	os.Chmod(secret, 0o644)
	if rc := e.ctl("update"); rc != 1 || !strings.Contains(e.err.String(), "password_file /etc/dmz/he/update.secret: mode 0644; it must be 0600 (nobody else may read it)") || strings.Contains(e.err.String(), "s3cr3t") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	os.Chmod(secret, 0o600)
	os.WriteFile(secret, []byte("\n"), 0o600)
	if rc := e.ctl("update"); rc != 1 || !strings.Contains(e.err.String(), "password_file /etc/dmz/he/update.secret is empty") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	os.Remove(secret)
	os.Symlink("/etc/hostname", secret)
	if rc := e.ctl("update"); rc != 1 || !strings.Contains(e.err.String(), "password_file /etc/dmz/he/update.secret: ") {
		t.Errorf("symlink: rc %d %q", rc, e.err)
	}
	// no WAN address yet
	e2, _, _ := setup(t, "gateway-6in4.yml")
	e2.run.On(`^ip -j -4 addr show`, apply.Result{Stdout: "[]"})
	if rc := e2.ctl("update"); rc != 1 || e2.err.String() != "the WAN wan0 has no IPv4 address yet\n" {
		t.Errorf("rc %d %q", rc, e2.err)
	}
	// no tunnel
	e3 := newEnv(t, "gateway-standalone.yml")
	if rc := e3.ctl("update"); rc != 1 || e3.err.String() != "dmzctl: no 6in4 tunnel configured (wan.ipv6.mode: tunnel)\n" {
		t.Errorf("rc %d %q", rc, e3.err)
	}
}

// R-SEC-2: the fetch refuses any scheme but https.
func TestFetchRefusesHTTP_RHE6(t *testing.T) {
	if _, err := fetch("http://example.invalid/x", "u", "p"); err == nil || err.Error() != "the update URL must be https://" {
		t.Errorf("%v", err)
	}
}

// R-SEC-2: no redirect is followed and credentials never reach another URL.
func TestFetchNoRedirect_RHE6(t *testing.T) {
	var auth string
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { auth = r.Header.Get("Authorization") }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }))
	defer srv.Close()
	// the test server's certificate is not trusted: the request fails before any redirect, and nothing reaches the other server
	if _, err := fetch(srv.URL, "u", "p"); err == nil || !strings.HasPrefix(err.Error(), "cannot reach the broker: ") {
		t.Errorf("%v", err)
	}
	if auth != "" {
		t.Error("credentials were forwarded")
	}
	if noRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("redirects are followed")
	}
}

func TestStatus_RHE6(t *testing.T) {
	e, _, _ := setup(t, "gateway-6in4.yml")
	ipRunner(e, "198.51.100.7", "any")
	e.run.On(`^ping -6 -n -c 2 -W 2 `, apply.Result{Stdout: "2 packets transmitted, 2 received, 0% packet loss\n"})
	e.run.On(`^ip -6 route show default$`, apply.Result{Stdout: "default via 2001:470:1f0a:1234::1 dev he-wan0 metric 1024\n"})
	e.ctl("update")
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	out := e.out.String()
	for _, s := range []string{"tunnel he-wan0 (he): server ", "  device   UNKNOWN  local any  remote 198.51.100.30  ttl 255\n", " answers (ping -6)\n",
		"  default  default via 2001:470:1f0a:1234::1 dev he-wan0 metric 1024\n", "  routed   "} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	// the age of the last update is wall-clock seconds: 0 or 1 (a second boundary may fall between the update and the status, as in CI run 198)
	if !regexp.MustCompile(`  update   last [01]s ago: good 198\.51\.100\.7 \(198\.51\.100\.7\); every 5 minutes by dmz-he-update\.timer\n`).MatchString(out) {
		t.Errorf("no update line in\n%s", out)
	}
	e2, _, _ := setup(t, "gateway-6in4.yml")
	e2.run.On(`^ip -d -j link show`, apply.Result{Code: 1})
	e2.run.On(`^ping `, apply.Result{Stdout: "0 received"})
	e2.ctl("status")
	for _, s := range []string{"  device   MISSING (networkd has not created it)\n", "does not answer (ping -6)\n", "  default  no IPv6 default route\n", "last never: -"} {
		if !strings.Contains(e2.out.String(), s) {
			t.Errorf("missing %q in\n%s", s, e2.out)
		}
	}
}

// R-HE-7: with the tunnel switched off, update and status say so, exit 0 and never call the broker.
func TestTunnelOff_RHE7(t *testing.T) {
	e, calls, _ := setup(t, "gateway-6in4.yml")
	b, _ := os.ReadFile(e.cfg)
	if err := os.WriteFile(e.cfg, []byte(strings.Replace(string(b), "    tunnel:\n", "    tunnel:\n      enabled: false\n", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"update"}, {"update", "--if-changed"}, {"status"}} {
		if rc := e.ctl(args...); rc != 0 || !strings.Contains(e.out.String(), "the 6in4 tunnel is off (wan.ipv6.tunnel.enabled: false)") {
			t.Errorf("%v: rc %d, out %q, err %q", args, rc, e.out, e.err)
		}
	}
	if len(*calls) != 0 || len(e.run.Ran("ip tunnel")) != 0 {
		t.Errorf("the broker was called (%v) or the tunnel touched (%v)", *calls, e.run.Ran("ip tunnel"))
	}
}

// R-HE-6 (report-61): HE.net answers `good 127.0.0.1` to a request it could not apply (wrong tunnel id, login or key). That is a failure, so
// the state says ok false and the 5-minute --if-changed timer asks again instead of keeping a dead tunnel; status shows it was not accepted.
func TestUpdate_RHE6_Report61_Good127IsAFailure(t *testing.T) {
	e, calls, answer := setup(t, "gateway-6in4.yml")
	ipRunner(e, "198.51.100.7", "198.51.100.7")
	*answer = "good 127.0.0.1"
	if rc := e.ctl("update"); rc != 1 || !strings.HasPrefix(e.err.String(), "198.51.100.7: the broker did not accept the update: good 127.0.0.1 (") ||
		!strings.Contains(e.err.String(), "tunnel_id") {
		t.Errorf("rc %d out %q err %q", rc, e.out, e.err)
	}
	if st := readStateT(t, e); st["ok"] != false {
		t.Errorf("state %v", st)
	}
	*calls = nil
	*answer = "good 198.51.100.7"
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(*calls) != 1 {
		t.Errorf("the timer must retry after good 127.0.0.1: rc %d calls %v", rc, *calls)
	}
	*answer = "nochg 127.0.0.1"
	e.ctl("update")
	if st := readStateT(t, e); st["ok"] != false {
		t.Errorf("nochg 127.0.0.1: state %v", st)
	}
	// a state file from 1.40.98 says ok true for good 127.0.0.1: the timer still asks again
	os.WriteFile(filepath.Join(e.root, "var/lib/dmz/he-update.json"), []byte(`{"ip": "198.51.100.7", "when": 1, "ok": true, "result": "good 127.0.0.1"}`), 0o644)
	*calls = nil
	if e.ctl("update", "--if-changed"); len(*calls) != 1 {
		t.Errorf("an old ok state for good 127.0.0.1 must not stop the retry: %v", *calls)
	}
	e.run.On(`^ping -6`, apply.Result{Stdout: "2 packets transmitted, 0 received"})
	e.ctl("status")
	// the seconds since the update depend on the machine's speed (CI 1630 saw 1s): any number of seconds
	if !regexp.MustCompile(`  update   last \d+s ago: nochg 127\.0\.0\.1 \(198\.51\.100\.7\), NOT ACCEPTED;`).MatchString(e.out.String()) {
		t.Errorf("status %q", e.out)
	}
}
