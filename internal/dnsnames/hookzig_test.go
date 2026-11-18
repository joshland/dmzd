// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The differential test of the Zig hook binary kea-leaselink (hook/kea-leaselink, R-DNSN-13) against the Go child's HookEvents/SendHook: the same environment
// table goes to both, and the events the binary puts on the names socket must equal what the Go child would send. It needs the built binary
// (`make hook`, or KEA_LEASELINK=/path); without it the tests skip, with the reason.

func zigHookBinary(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the Zig hook is Linux only")
	}
	cands := []string{os.Getenv("KEA_LEASELINK"), "../../bin/kea-leaselink", "../../hook/kea-leaselink/zig-out/bin/kea-leaselink"}
	for _, p := range cands {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	t.Skip("kea-leaselink is not built (run `make hook`, which needs zig, or set KEA_LEASELINK)")
	return ""
}

// fakeNames is a names daemon stand-in: it records each request line and answers with reply.
type fakeNames struct {
	root  string
	ln    net.Listener
	mu    sync.Mutex
	lines []string
	reply string
	hang  bool
}

func newFakeNames(t *testing.T) *fakeNames {
	t.Helper()
	root, err := os.MkdirTemp("", "kl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeNames{root: root, reply: `{"ok":true}`}
	f.ln, err = net.Listen("unix", filepath.Join(root, "run/dmz/dnsnames.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.ln.Close() })
	go func() {
		for {
			c, err := f.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReaderSize(c, 1<<20).ReadString('\n')
				f.mu.Lock()
				f.lines = append(f.lines, line)
				reply, hang := f.reply, f.hang
				f.mu.Unlock()
				if hang {
					time.Sleep(5 * time.Second)
					return
				}
				fmt.Fprintln(c, reply)
			}()
		}
	}()
	return f
}

func (f *fakeNames) set(reply string, hang bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply, f.hang = reply, hang
}

func (f *fakeNames) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

// runZig runs the binary with exactly this environment (plus DMZ_ROOT) and returns its exit code.
func runZig(t *testing.T, bin string, f *fakeNames, point string, env map[string]string) (int, string) {
	t.Helper()
	cmd := exec.Command(bin, point)
	cmd.Env = []string{"DMZ_ROOT=" + f.root}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	}
	t.Fatal(err)
	return -1, ""
}

// wire is what the daemon decodes: the Go child's events pass through the same JSON, so an invalid UTF-8 byte compares as the daemon sees it.
func wire(t *testing.T, evs []Event) []Event {
	t.Helper()
	b, err := json.Marshal(Request{Cmd: "event", Events: evs})
	if err != nil {
		t.Fatal(err)
	}
	var rq Request
	if err := json.Unmarshal(b, &rq); err != nil {
		t.Fatal(err)
	}
	return rq.Events
}

func batchEnv(n int, size string) map[string]string {
	m := map[string]string{"KEA_LEASES4_SIZE": size}
	for i := 0; i < n; i++ {
		m[fmt.Sprintf("KEA_LEASES4_AT%d_ADDRESS", i)] = fmt.Sprintf("10.%d.%d.%d", i/65536, i/256%256, i%256+1)
		m[fmt.Sprintf("KEA_LEASES4_AT%d_HOSTNAME", i)] = fmt.Sprintf("h%d.example.net.", i)
		m[fmt.Sprintf("KEA_LEASES4_AT%d_HWADDR", i)] = "02:00:00:00:00:01"
		m[fmt.Sprintf("KEA_LEASES4_AT%d_VALID_LIFETIME", i)] = "3600"
		m[fmt.Sprintf("KEA_LEASES4_AT%d_CLTT", i)] = "1794000000"
	}
	return m
}

func TestHookZig_RDNSN13_MatchesGoChild(t *testing.T) {
	bin := zigHookBinary(t)
	single := func(extra map[string]string) map[string]string {
		m := map[string]string{"KEA_LEASE4_ADDRESS": "192.168.17.5"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name  string
		point string
		env   map[string]string
	}{
		{"committed full", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": "PC1.", "KEA_LEASE4_HWADDR": "aa:bb", "KEA_LEASE4_VALID_LIFETIME": "3600", "KEA_LEASE4_CLTT": "100", "KEA_LEASE4_STATE": "0"})},
		{"committed minimal", "lease4_committed", single(nil)},
		{"renew", "lease4_renew", single(map[string]string{"KEA_LEASE4_HOSTNAME": "pc", "KEA_LEASE4_CLTT": "1794000000", "KEA_LEASE4_VALID_LIFETIME": "7200"})},
		{"release without hostname", "lease4_release", single(nil)},
		{"expire", "lease4_expire", single(map[string]string{"KEA_LEASE4_HOSTNAME": "gone"})},
		{"decline with state", "lease4_decline", single(map[string]string{"KEA_LEASE4_STATE": "1"})},
		{"recover", "lease4_recover", single(map[string]string{"KEA_LEASE4_STATE": "2"})},
		{"older variable names", "lease4_release", map[string]string{"LEASE4_ADDRESS": "192.168.17.5", "LEASE4_HOSTNAME": "old", "LEASE4_VALID_LIFETIME": "60"}},
		{"empty KEA_ falls back", "lease4_committed", map[string]string{"KEA_LEASE4_ADDRESS": "", "LEASE4_ADDRESS": "10.9.9.9", "KEA_LEASE4_HOSTNAME": "", "LEASE4_HOSTNAME": "fb"}},
		{"KEA_ wins over older", "lease4_committed", map[string]string{"KEA_LEASE4_ADDRESS": "10.1.1.1", "LEASE4_ADDRESS": "10.2.2.2"}},
		{"raw hostname, quotes and backslash", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": "a\"b\\c d"})},
		{"control bytes in hostname", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": "a\x01b\x7fc\td"})},
		{"html characters", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": "<a&b>"})},
		{"utf-8 hostname", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": "Büro-é.example.net."})},
		{"invalid utf-8 hostname", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": "a\xffb"})},
		{"long hostname", "lease4_committed", single(map[string]string{"KEA_LEASE4_HOSTNAME": strings.Repeat("a", 300)})},
		{"address is not validated", "lease4_committed", map[string]string{"KEA_LEASE4_ADDRESS": "not-an-ip"}},
		{"non-numeric numbers", "lease4_committed", single(map[string]string{"KEA_LEASE4_VALID_LIFETIME": "abc", "KEA_LEASE4_CLTT": "1e3", "KEA_LEASE4_STATE": "x"})},
		{"signed and padded numbers", "lease4_committed", single(map[string]string{"KEA_LEASE4_VALID_LIFETIME": "+60", "KEA_LEASE4_CLTT": "-5", "KEA_LEASE4_STATE": " 1"})},
		{"overflowing numbers clamp", "lease4_committed", single(map[string]string{"KEA_LEASE4_VALID_LIFETIME": "99999999999999999999", "KEA_LEASE4_CLTT": "-99999999999999999999"})},
		{"zero numbers are omitted", "lease4_committed", single(map[string]string{"KEA_LEASE4_VALID_LIFETIME": "0", "KEA_LEASE4_CLTT": "0", "KEA_LEASE4_STATE": "0"})},
		{"unsupported point", "lease6_committed", single(nil)},
		{"single point without address", "lease4_committed", map[string]string{"KEA_LEASE4_HOSTNAME": "x"}},
		{"batch of three, one without address", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": "3",
			"KEA_LEASES4_AT0_ADDRESS": "192.168.17.5", "KEA_LEASES4_AT0_HOSTNAME": "a",
			"KEA_LEASES4_AT2_ADDRESS": "192.168.17.7", "KEA_LEASES4_AT2_HOSTNAME": "c"}},
		{"batch older names", "leases4_committed", map[string]string{"LEASES4_SIZE": "1", "LEASES4_AT0_ADDRESS": "10.0.0.1", "LEASES4_AT0_HOSTNAME": "o"}},
		{"batch size padded", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": " 1 ", "KEA_LEASES4_AT0_ADDRESS": "10.0.0.1"}},
		{"batch size plus sign", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": "+1", "KEA_LEASES4_AT0_ADDRESS": "10.0.0.1"}},
		{"batch size zero", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": "0"}},
		{"batch size missing", "leases4_committed", map[string]string{}},
		{"batch size not a number", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": "many"}},
		{"batch size negative", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": "-1"}},
		{"batch size huge", "leases4_committed", map[string]string{"KEA_LEASES4_SIZE": "100000"}},
		{"batch of 4097", "leases4_committed", batchEnv(4097, "4097")},
		{"batch of 4096", "leases4_committed", batchEnv(4096, "4096")},
		{"batch of 300 (the old Zig cap was 256)", "leases4_committed", batchEnv(300, "300")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNames(t)
			want, goErr := HookEvents(tc.point, func(k string) string { return tc.env[k] })
			code, out := runZig(t, bin, f, tc.point, tc.env)
			got := f.requests()
			switch {
			case goErr != nil:
				if code != 1 || len(got) != 0 {
					t.Fatalf("Go child fails (%v); zig exit %d, %d requests, output %q", goErr, code, len(got), out)
				}
			case len(want) == 0:
				if code != 0 || len(got) != 0 {
					t.Fatalf("nothing to send; zig exit %d, %d requests, output %q", code, len(got), out)
				}
			default:
				if code != 0 || len(got) != 1 {
					t.Fatalf("zig exit %d, %d requests, output %q", code, len(got), out)
				}
				var rq Request
				if err := json.Unmarshal([]byte(got[0]), &rq); err != nil {
					t.Fatalf("request is not JSON: %v\n%s", err, got[0])
				}
				if rq.Cmd != "event" || rq.Remote {
					t.Fatalf("request %+v", rq)
				}
				if exp := wire(t, want); !reflect.DeepEqual(rq.Events, exp) {
					t.Fatalf("events differ\n zig: %+v\n go:  %+v", rq.Events, exp)
				}
			}
		})
	}
}

func TestHookZig_RDNSN13_FailureBehaviour(t *testing.T) {
	bin := zigHookBinary(t)
	env := map[string]string{"KEA_LEASE4_ADDRESS": "192.168.17.5", "KEA_LEASE4_HOSTNAME": "pc"}
	t.Run("daemon refuses the event", func(t *testing.T) {
		f := newFakeNames(t)
		f.set(`{"ok":false,"error":"event lease4_committed without an address"}`, false)
		if code, _ := runZig(t, bin, f, "lease4_committed", env); code != 1 {
			t.Fatalf("exit %d", code)
		}
	})
	t.Run("daemon not running", func(t *testing.T) {
		f := newFakeNames(t)
		f.ln.Close()
		start := time.Now()
		if code, _ := runZig(t, bin, f, "lease4_committed", env); code != 1 || time.Since(start) > 2500*time.Millisecond {
			t.Fatalf("exit %d after %v", code, time.Since(start))
		}
	})
	t.Run("daemon that never answers is cut off at 2 s", func(t *testing.T) {
		f := newFakeNames(t)
		f.set("", true)
		start := time.Now()
		code, _ := runZig(t, bin, f, "lease4_committed", env)
		if d := time.Since(start); code != 1 || d < 1800*time.Millisecond || d > 10*time.Second {
			t.Fatalf("exit %d after %v", code, d)
		}
	})
	t.Run("wrong arguments", func(t *testing.T) {
		f := newFakeNames(t)
		for _, args := range [][]string{{}, {"a", "b"}} {
			cmd := exec.Command(bin, args...)
			cmd.Env = []string{"DMZ_ROOT=" + f.root}
			err := cmd.Run()
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
				t.Fatalf("args %v: %v", args, err)
			}
		}
	})
}
