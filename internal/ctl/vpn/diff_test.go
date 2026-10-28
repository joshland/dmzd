// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Differential test against the formula's dmzctl (R-CLI-28 to R-CLI-34): the same read-only commands and --dry-run edits on the VPN examples
// must print the same text, on the same stream, with the same status. Skipped without python3, PyYAML or ../dmz-formula.

func formulaCtl(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "dmz-formula", "bin", "dmzctl"))
	if err != nil {
		t.Skip(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Skip("formula not available")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	if err := exec.Command("python3", "-c", "import yaml").Run(); err != nil {
		t.Skip("PyYAML not available")
	}
	return p
}

func pyRun(t *testing.T, ctl string, e *env, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command("python3", append([]string{ctl, "-c", e.cfg}, args...)...)
	cmd.Env = append(os.Environ(), "DMZ_ROOT="+e.root, "PYTHONIOENCODING=utf-8", "PYTHONDONTWRITEBYTECODE=1")
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	rc := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		rc = ee.ExitCode()
	}
	return rc, so.String(), se.String()
}

func TestDiff_Formula(t *testing.T) {
	ctl := formulaCtl(t)
	pub := genkey(t)
	for _, example := range []string{"gateway-ha-vpn.yml", "gateway-vpn-policy.yml"} {
		e := newEnv(t, example)
		m := e.model()
		var tunnel, client, site string
		for _, tn := range m.Tunnels() {
			if tunnel == "" {
				tunnel = tn.Name
			}
			for _, p := range tn.Peers {
				if p.Site() && site == "" {
					site = p.Name
				}
				if !p.Site() && client == "" {
					client = p.Name
				}
			}
		}
		cases := [][]string{
			{"vpn", "access"}, {"vpn", "access", "--internet"},
			{"vpn", "map"}, {"vpn", "map", "--format", "mermaid"}, {"vpn", "map", "--format", "dot"},
			{"vpn", "client", "list"}, {"vpn", "site", "list"}, {"vpn", "ns", "exec", "nonesuch", "x"},
			{"vpn", "policy", "show", tunnel}, {"vpn", "policy", "show", tunnel, "--peer"},
			{"vpn", "key", "show-public", tunnel}, {"vpn", "key", "show-public", "ghost"},
			{"vpn", "explain", tunnel, "--to", "8.8.8.8", "--port", "443"},
			{"vpn", "explain", "nobody", "--to", "8.8.8.8"},
			{"vpn", "request", "list"}, {"vpn", "request", "show", "ghost"},
			{"vpn", "init", "guests", "--dry-run"},
			{"vpn", "init", "guests", "--tunnel", "wgg0", "--endpoint", "vpn.example.net:51830", "--dry-run"},
			{"vpn", "site", "add", "branch2", "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "192.168.60.0/24,192.168.61.0/24", "--dry-run"},
			{"vpn", "site", "add", "branch2", "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "192.168.60.0/24", "--isolate", "--ns", "iso", "--dry-run"},
			{"vpn", "site", "add", "branch2", "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "192.168.60.0/24", "--bird", "--asn", "65030", "--dry-run"},
			{"vpn", "site", "add", "branch2", "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "10.10.0.0/24", "--dry-run"},
			{"vpn", "site", "add", "branch2", "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "x", "--dry-run"},
			{"vpn", "site", "add", client, "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "192.168.60.0/24", "--dry-run"},
			{"vpn", "site", "add", "branch2", "--endpoint", "b.example.org:51900", "--pubkey", pub, "--remote", "192.168.60.0/24", "--tunnel", tunnel, "--dry-run"},
			{"vpn", "client", "rotate", client, "--pubkey", pub, "--dry-run"},
			{"vpn", "client", "rm", client, "--dry-run"}, {"vpn", "client", "rm", "ghost", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--default", "allow", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--add-rule", "permit 192.168.9.0/24 udp/53", "--add-rule", "deny lan tcp/1-5,9", "--position", "1", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--del-rule", "1", "--del-rule", "1", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--del-rule", "99", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--inbound-default", "allow", "--add-inbound-rule", "permit lan tcp/3389", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--internet-allow-private", "true", "--egress-ip", "none", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--add-rule", "permit nowhere", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--add-rule", "permit", "--dry-run"},
			{"vpn", "policy", "set", tunnel, "--dry-run"},
		}
		if client != "" {
			cases = append(cases, []string{"vpn", "client", "show", client}, []string{"vpn", "policy", "show", client},
				[]string{"vpn", "explain", client, "--to", "10.10.0.1", "--proto", "icmp"},
				[]string{"vpn", "policy", "set", client, "--peer", "--add-rule", "permit internet tcp/80,443", "--dry-run"})
		}
		if site != "" {
			cases = append(cases, []string{"vpn", "site", "show", site}, []string{"vpn", "site", "show", site, "--remote"},
				[]string{"vpn", "site", "rm", site, "--dry-run"}, []string{"vpn", "client", "show", site})
		}
		type res struct {
			rc        int
			out, errs string
		}
		py := make([]res, len(cases))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, args := range cases {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				py[i].rc, py[i].out, py[i].errs = pyRun(t, ctl, e, args...)
			}()
		}
		wg.Wait()
		for i, args := range cases {
			grc, gout, gerr := e.run(args...)
			p := py[i]
			if grc == p.rc && gerr == p.errs && (gout == p.out || sameDiff(gout, p.out)) {
				continue
			}
			t.Errorf("%s %v\n go: rc=%d\nstdout:\n%s\nstderr:\n%s\n py: rc=%d\nstdout:\n%s\nstderr:\n%s", example, args, grc, gout, gerr, p.rc, p.out, p.errs)
		}
	}
}

// sameDiff accepts two unified diffs of the same change that differ only in where difflib and the Go diff put the hunk boundaries and which
// of several equivalent alignments they pick (the diff engine is internal/cli's, not this package's): both add and remove the same lines.
func sameDiff(a, b string) bool {
	if !strings.HasPrefix(a, "--- current\n") || !strings.HasPrefix(b, "--- current\n") {
		return false
	}
	lines := func(s string) []string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if (strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-")) && !strings.HasPrefix(l, "+++") && !strings.HasPrefix(l, "---") {
				out = append(out, l)
			}
		}
		sort.Strings(out)
		return out
	}
	x, y := lines(a), lines(b)
	return strings.Join(x, "\n") == strings.Join(y, "\n")
}
