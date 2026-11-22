// SPDX-License-Identifier: GPL-2.0-only

package emergency

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
)

type fakeDaemon struct {
	calls []string
	posts []emergency.Request
	open  bool
}

func startDaemon(t *testing.T) (*fakeDaemon, string) {
	f := &fakeDaemon{}
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/emergency", func(w http.ResponseWriter, r *http.Request) {
		f.calls = append(f.calls, r.Method)
		switch r.Method {
		case "POST":
			var q emergency.Request
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &q)
			f.posts = append(f.posts, q)
			f.open = true
			_ = json.NewEncoder(w).Encode(map[string]any{"status": emergency.Status{Open: true, Iface: q.Iface, Address: q.Address, From: q.From, Port: 8443, SecondsLeft: q.Seconds}, "token": "dmzt_ONCE"})
		case "DELETE":
			f.open = false
			_, _ = w.Write([]byte(`{"closed":true}`))
		default:
			_ = json.NewEncoder(w).Encode(emergency.Status{Open: f.open, Address: "203.0.113.5", From: emergency.Nets{"198.51.100.0/24"}, Port: 8443, SecondsLeft: 540, TokenAge: 60})
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f, sock
}

// ifaceAddrs is what the fake `ip -j addr show dev eth0` answers in these tests.
var ifaceAddrs = []string{"203.0.113.2"}

func fakeIP(addrs ...string) *apply.FakeRunner {
	var ai []map[string]any
	for _, a := range addrs {
		ai = append(ai, map[string]any{"family": "inet", "local": a})
	}
	b, _ := json.Marshal([]any{map[string]any{"ifname": "eth0", "addr_info": ai}})
	f := &apply.FakeRunner{}
	f.On(`^ip -j addr show dev eth0`, apply.Result{Stdout: string(b)})
	f.On(`^ip -j addr show dev (lo9|none)`, apply.Result{Stdout: "[]"})
	return f
}

func exec(sock string, args ...string) (int, string, string) {
	return execIP(sock, fakeIP(ifaceAddrs...), args...)
}

func execIP(sock string, run apply.Runner, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	c := &cli.Ctx{Runner: run, Prog: "dmzctl", Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Env: func(string) string { return "" }, Socket: sock,
		Now: time.Now, Ctx: context.Background()}
	code := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"emergency"}, args...))
	return code, out.String(), errb.String()
}

// R-CLI-58: the refusals are made before the daemon is asked; the daemon sees no request.
func TestListenOn_RCLI58_RefusesBeforeAskingTheDaemon(t *testing.T) {
	f, sock := startDaemon(t)
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no --from for a public address", []string{"listen-on", "--iface", "eth0", "--address", "203.0.113.5"}, "--from"},
		{"no --iface", []string{"listen-on", "--address", "203.0.113.5", "--from", "198.51.100.0/24"}, "--iface"},
		{"interface without an address", []string{"listen-on", "--iface", "lo9"}, "has no address"},
		{"wildcard", []string{"listen-on", "--iface", "eth0", "--address", "0.0.0.0", "--from", "198.51.100.0/24"}, "wildcard"},
		{"name", []string{"listen-on", "--iface", "eth0", "--address", "fw.example", "--from", "198.51.100.0/24"}, "not a name"},
		{"match-all", []string{"listen-on", "--iface", "eth0", "--address", "203.0.113.5", "--from", "0.0.0.0/0"}, "every address"},
		{"too long", []string{"listen-on", "--iface", "eth0", "--address", "203.0.113.5", "--from", "198.51.100.0/24", "--for", "2h"}, "maximum"},
		{"bad duration", []string{"listen-on", "--iface", "eth0", "--address", "203.0.113.5", "--from", "198.51.100.0/24", "--for", "soon"}, "duration"},
	} {
		code, _, errs := exec(sock, c.args...)
		if code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: code %d stderr %q, want %q", c.name, code, errs, c.want)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("the daemon was asked: %v", f.calls)
	}
}

// R-SEC-45: the token is printed once, by listen-on, and never by status.
func TestListenOn_RSEC45_TokenPrintedOnceAndStatusNeverShowsIt(t *testing.T) {
	f, sock := startDaemon(t)
	code, out, errs := exec(sock, "listen-on", "--iface", "eth0", "--address", "203.0.113.5", "--from", "198.51.100.0/24", "--for", "10m")
	if code != 0 {
		t.Fatalf("code %d %s", code, errs)
	}
	if strings.Count(out, "dmzt_ONCE") != 1 || strings.Contains(errs, "dmzt_ONCE") {
		t.Errorf("token must be on stdout exactly once:\n%s\nstderr: %s", out, errs)
	}
	if len(f.posts) != 1 || f.posts[0].Seconds != 600 {
		t.Errorf("posted %+v", f.posts)
	}
	code, out, _ = exec(sock, "status")
	if code != 0 || strings.Contains(out, "dmzt_") || !strings.Contains(out, "203.0.113.5") || !strings.Contains(out, "198.51.100.0/24") || !strings.Contains(out, "9 min") {
		t.Errorf("status %d:\n%s", code, out)
	}
}

func TestOffAndStatus_RCLI58(t *testing.T) {
	f, sock := startDaemon(t)
	if _, out, _ := exec(sock, "status"); !strings.Contains(out, "no emergency listener") {
		t.Errorf("closed status: %s", out)
	}
	exec(sock, "listen-on", "--iface", "eth0", "--address", "203.0.113.5", "--from", "198.51.100.0/24")
	if code, _, _ := exec(sock, "off"); code != 0 || f.open {
		t.Errorf("off: code %d open %v", code, f.open)
	}
}

func TestNoDaemon_RCLI58(t *testing.T) {
	code, _, errs := exec(filepath.Join(t.TempDir(), "none.sock"), "off")
	if code == 0 || !strings.Contains(errs, "dmzd") {
		t.Errorf("code %d %q", code, errs)
	}
}

// Q-CLI-17: a private interface address and no other flag; the request reaches the daemon as typed (the daemon applies the defaults itself).
func TestListenOn_RCLI58_Q_CLI17_PrivateAddressNeedsNothingElse(t *testing.T) {
	f, sock := startDaemon(t)
	code, _, errs := execIP(sock, fakeIP("10.0.0.1"), "listen-on", "--iface", "eth0")
	if code != 0 {
		t.Fatalf("code %d %s", code, errs)
	}
	if len(f.posts) != 1 || f.posts[0].Iface != "eth0" || len(f.posts[0].From) != 0 {
		t.Errorf("posted %+v", f.posts)
	}
}

// Q-CLI-17: several private addresses are refused with the list, and the daemon is not asked.
func TestListenOn_RCLI58_Q_CLI17_SeveralPrivateAddresses(t *testing.T) {
	f, sock := startDaemon(t)
	code, _, errs := execIP(sock, fakeIP("10.0.0.1", "192.168.1.1"), "listen-on", "--iface", "eth0")
	if code == 0 || !strings.Contains(errs, "10.0.0.1, 192.168.1.1") || !strings.Contains(errs, "--address") || len(f.calls) != 0 {
		t.Errorf("code %d stderr %q calls %v", code, errs, f.calls)
	}
}

// Q-CLI-17: --from is repeatable and all of them reach the daemon; status lists them.
func TestListenOn_RCLI58_Q_CLI17_RepeatedFrom(t *testing.T) {
	f, sock := startDaemon(t)
	code, out, errs := execIP(sock, fakeIP("10.0.0.1"), "listen-on", "--iface", "eth0", "--from", "10.1.0.0/16", "--from", "192.168.5.0/24")
	if code != 0 {
		t.Fatalf("code %d %s", code, errs)
	}
	if len(f.posts) != 1 || strings.Join(f.posts[0].From, ",") != "10.1.0.0/16,192.168.5.0/24" || !strings.Contains(out, "10.1.0.0/16, 192.168.5.0/24") {
		t.Errorf("posted %+v\n%s", f.posts, out)
	}
}

// Q-CLI-17: --address naming an address the interface lacks is added only on an addressed interface.
func TestListenOn_RCLI58_Q_CLI17_AddressNotOnTheInterface(t *testing.T) {
	f, sock := startDaemon(t)
	if code, _, errs := execIP(sock, fakeIP("10.0.0.1"), "listen-on", "--iface", "eth0", "--address", "10.0.0.77"); code != 0 || len(f.posts) != 1 {
		t.Errorf("addressed interface: code %d %s posts %v", code, errs, f.posts)
	}
	f.posts = nil
	if code, _, errs := execIP(sock, fakeIP(), "listen-on", "--iface", "eth0", "--address", "10.0.0.77"); code == 0 || !strings.Contains(errs, "has no address") || len(f.posts) != 0 {
		t.Errorf("bare interface: code %d %s posts %v", code, errs, f.posts)
	}
}
