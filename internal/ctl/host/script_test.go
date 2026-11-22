// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-52, R-CLI-54, R-CLI-64: the WHOLE assembled rollback script, as text, run under sh with shims for every command it calls. An earlier version
// put the status rewrite after `exit $RC`, so it never ran; no test ran the script text itself. Every stage must run, in order, and the exit status is 0.
func TestRollbackScript_RCLI52_WholeScriptRunsEveryStageInOrder(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, tc := range []struct {
		name, was string
		networkd  string // the networkd stage that must show in the log
	}{
		{"networkd was off: disabled again", "0", "systemctl disable --now systemd-networkd.service"},
		{"networkd was on: reloaded, left running", "1", "networkctl reload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, state, sys := filepath.Join(dir, "bin"), filepath.Join(dir, "state"), filepath.Join(dir, "sys")
			for _, d := range []string{bin, state, filepath.Join(sys, "enp1s0")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			logf := filepath.Join(dir, "calls.log")
			// every shim appends its name and arguments to the log and succeeds
			for _, cmd := range []string{"systemctl", "nft", "ip", "networkctl", "logger", "sed"} {
				shim := "#!/bin/sh\necho \"" + cmd + " $*\" >> " + logf + "\nexit 0\n"
				if err := os.WriteFile(filepath.Join(bin, cmd), []byte(shim), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// the state files the script reads
			if err := os.WriteFile(filepath.Join(state, "takeover-suppressed.units"), []byte("dnsmasq.service 1 1 1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "takeover-status.json"), []byte("{\n  \"state\": \"running\",\n  \"started\": \"x\"\n}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			live := liveRestore(liveAddrs, liveRoutes4, liveRoutes6)
			text := assembleRollbackScript(tc.was, live)
			text = strings.ReplaceAll(text, "/var/lib/dmz/", state+"/")
			text = strings.ReplaceAll(text, "/sys/class/net/", sys+"/")
			script := filepath.Join(dir, "rollback.sh")
			if err := os.WriteFile(script, []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(sh, script)
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the script exits non-zero: %v\n%s\n%s", err, out, text)
			}
			b, _ := os.ReadFile(logf)
			log := string(b)
			prev, prevWhat := -1, ""
			for _, stage := range [][2]string{
				{"nft delete", "nft delete table inet dmz"},
				{"networkd", tc.networkd},
				{"NetworkManager", "systemctl enable --now NetworkManager.service NetworkManager-dispatcher.service"},
				{"suppressed restore", "systemctl start dnsmasq.service"},
				{"status rewritten", "sed -i"},
				{"live restore", "ip addr add 203.0.113.2/29 dev enp1s0"},
				{"live restore route", "ip route replace default via 203.0.113.1 dev enp1s0"},
				{"success logged", "logger -t dmzctl host rollback: previous addresses and routes restored"},
			} {
				i := strings.Index(log, stage[1])
				if i < 0 {
					t.Fatalf("stage %q did not run (%q):\n%s", stage[0], stage[1], log)
				}
				if i < prev {
					t.Errorf("stage %q ran before %q:\n%s", stage[0], prevWhat, log)
				}
				prev, prevWhat = i, stage[0]
			}
			if tc.was == "1" && strings.Contains(log, "disable --now systemd-networkd") {
				t.Errorf("networkd was running before the takeover and is left running:\n%s", log)
			}
		})
	}
}
