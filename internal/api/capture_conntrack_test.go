// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// scriptRunner answers by program: tcpdump and conntrack each have their own result.
type scriptRunner struct {
	mu              sync.Mutex
	cmds            []apply.Cmd
	dump, conntrack apply.Result
}

func (r *scriptRunner) Run(_ context.Context, cmd apply.Cmd) apply.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, cmd)
	if cmd.Argv[0] == "conntrack" {
		return r.conntrack
	}
	return r.dump
}

// R-AI-12 item 5, R-AI-13: after the capture dmzd looks the flow up in conntrack, read-only (`conntrack -L` with filters), and the answer carries the
// entries and the findings they give: an entry with no source NAT for a private source is conntrack-no-nat. A box without the conntrack tool answers the
// capture all the same and says why the lookup is missing.
func TestCapture_RAI13_ConntrackLookup(t *testing.T) {
	const entry = "tcp      6 300 ESTABLISHED src=10.10.0.5 dst=93.184.216.34 sport=40000 dport=443 src=93.184.216.34 dst=10.10.0.5 sport=443 dport=40000 mark=0 use=1\n"
	run := &scriptRunner{dump: apply.Result{Stdout: natLeakOutput}, conntrack: apply.Result{Stdout: entry}}
	code, out := postCapture(Handler(capService(t, run)), "", `{"interface":"lan0","hosts":["93.184.216.34"],"ports":[443],"protocol":"tcp"}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if len(run.cmds) != 4 {
		t.Fatalf("commands: %v", run.cmds)
	}
	for _, c := range run.cmds[1:] {
		if c.Argv[0] != "conntrack" || c.Argv[1] != "-L" || c.Shell != "" {
			t.Errorf("not a read-only conntrack list: %v", c.Argv)
		}
	}
	cts, _ := out["conntrack"].([]any)
	if len(cts) != 1 { // the three lookups return the same entry: it is listed once
		t.Fatalf("conntrack: %v", out["conntrack"])
	}
	e := cts[0].(map[string]any)
	if e["nat"] != "none" || e["state"] != "ESTABLISHED" || e["original"].(map[string]any)["src"] != "10.10.0.5" {
		t.Errorf("entry: %v", e)
	}
	found := false
	for _, f := range out["findings"].([]any) {
		found = found || f.(map[string]any)["id"] == "conntrack-no-nat"
	}
	if !found {
		t.Errorf("findings: %v", out["findings"])
	}

	run = &scriptRunner{dump: apply.Result{Stdout: natLeakOutput}, conntrack: apply.Result{Err: errors.New("executable file not found: conntrack")}}
	code, out = postCapture(Handler(capService(t, run)), "", `{"interface":"lan0","hosts":["93.184.216.34"],"ports":[443],"protocol":"tcp"}`)
	if code != 200 || !strings.Contains(out["conntrack_error"].(string), "conntrack") || len(out["conntrack"].([]any)) != 0 {
		t.Errorf("without the tool: %d %v", code, out)
	}
}

// R-DHCP-15, R-AI-12: on an HA node that serves DHCP, a relay's packet to the LAN VIP is the dhcp-to-vip finding of the capture, with the fix in its hint.
func TestCapture_RDHCP15_RelayToTheVIPIsAFinding(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, b, 0o640); err != nil {
		t.Fatal(err)
	}
	s.CaptureRunner = &scriptRunner{dump: apply.Result{Stdout: "1700000000.1 IP 10.99.0.1.67 > 10.10.0.254.67: BOOTP/DHCP, Request from aa:bb:cc:dd:ee:01, length 300\n"}}
	code, out := postCapture(Handler(s), "", `{"interface":"lan0","ports":[67],"protocol":"udp"}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	fs, _ := out["findings"].([]any)
	if len(fs) == 0 || fs[0].(map[string]any)["id"] != "dhcp-to-vip" || !strings.Contains(fs[0].(map[string]any)["hint"].(string), "AL-DHCP-1") {
		t.Errorf("findings: %v", out["findings"])
	}
}
