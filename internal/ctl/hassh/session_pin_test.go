// SPDX-License-Identifier: GPL-2.0-only

package hassh

import (
	"os"
	"strings"
	"testing"
)

// report-116: a session opened with a key the caller confirmed (the pairing token's) pins exactly that key, never trusts on first use, never reads the
// global known_hosts, and passes --ssh-identity on.
func TestOpenPinned_Report116_PinsTheKeyAndNeverTrustsOnFirstUse(t *testing.T) {
	dir := t.TempDir()
	s := &Session{login: "joshua", dest: "192.168.255.1", dir: dir, knownHosts: dir + "/known_hosts", hostKey: "ssh-ed25519 AAAAC3Nz", identity: "/home/joshua/.ssh/id_ed25519"}
	if err := s.PinHost("192.168.255.1"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.knownHosts); string(b) != "192.168.255.1 ssh-ed25519 AAAAC3Nz\n" {
		t.Errorf("known_hosts: %q", b)
	}
	for _, master := range []bool{true, false} {
		a := strings.Join(s.sshArgs("192.168.255.1", master), " ")
		for _, w := range []string{"StrictHostKeyChecking=yes", "UserKnownHostsFile=" + s.knownHosts, "GlobalKnownHostsFile=/dev/null", "HostKeyAlgorithms=ssh-ed25519",
			"-i /home/joshua/.ssh/id_ed25519", "joshua@192.168.255.1"} {
			if !strings.Contains(a, w) {
				t.Errorf("master=%v: %q lacks %q", master, a, w)
			}
		}
		if !master && !strings.Contains(a, "BatchMode=yes") {
			t.Errorf("a command after the master may never prompt: %s", a)
		}
	}
	// sudo with a password: the password goes on stdin, before the command's own input, never on the command line
	s.SetSudo("password", []byte("pw"))
	line, in := s.wrap("dmzctl bootstrap --export-pairing bundle", []byte("nonce\n"), true)
	if strings.Contains(line, "pw") || string(in) != "pw\nnonce\n" || !strings.HasPrefix(line, "sudo -S -p '' sh -c ") {
		t.Errorf("wrap: %q %q", line, in)
	}
}
