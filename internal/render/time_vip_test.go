// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const vipChronyScript = `
mount -t tmpfs none /run
ip netns add a; ip netns add c
ip link add va type veth peer name vc; ip link set va netns a; ip link set vc netns c
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n c addr add 10.10.0.50/24 dev vc; ip -n c link set vc up; ip -n c link set lo up
ip netns exec a chronyd -d -x -u root -f server.conf >server.log 2>&1 &
sleep 2
ip -n a addr add 10.10.0.254/24 dev va     # the VIP arrives after chrony started, as keepalived does it on a role change
ip netns exec a timeout 12 tcpdump -n -i va -l udp port 123 >srv.pcap 2>&1 &
sleep 1
ip netns exec c timeout 8 chronyd -Q -x -u root "server 10.10.0.254 iburst maxsamples 1" 'cmdport 0' 'pidfile c.pid' >client.log 2>&1 || true
kill %1 %2 2>/dev/null
`

// R-TIME-16: the chrony the box renders answers NTP sent to the HA VIP, and answers from the VIP, on the node that holds it, even when the VIP
// arrives after chrony started (a role change). Real chronyd in an unprivileged namespace. No bindaddress is needed (the file has none): chrony
// binds the wildcard. With `bindaddress` on the VIP and ip_nonlocal_bind it would work too (found by experiment); it is not used.
func TestTime_RTIME16_ChronyAnswersOnTheVIP(t *testing.T) {
	if testing.Short() {
		t.Skip("functional test: skipped with -short")
	}
	for _, bin := range []string{"chronyd", "ip", "unshare", "mount", "tcpdump"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	if err := exec.Command("unshare", "-Urmn", "true").Run(); err != nil {
		t.Skip("unprivileged user and network namespaces are not available")
	}
	m := adminModel(t, "primary", "") // the HA example, schema 2
	f := Render(m).File("/etc/chrony.conf")
	if f == nil {
		t.Fatal("no chrony.conf")
	}
	if strings.Contains(f.Content, "bindaddress") || strings.Contains(f.Content, "bindacqaddress") {
		t.Fatal("the rendered chrony.conf binds an address: it must keep the wildcard so that the VIP works after a role change")
	}
	// the rendered `allow` and `local` lines, with the box-only paths and upstream servers left out
	var conf []string
	for _, l := range strings.Split(f.Content, "\n") {
		if regexp.MustCompile(`^(allow |local |port )`).MatchString(l) {
			conf = append(conf, l)
		}
	}
	if len(conf) < 2 {
		t.Fatalf("no allow lines in the rendered file:\n%s", f.Content)
	}
	conf = append(conf, "cmdport 0", "pidfile server.pid")
	dir, err := os.MkdirTemp("", "chv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for name, content := range map[string]string{"server.conf": strings.Join(conf, "\n") + "\n", "run.sh": vipChronyScript} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("timeout", "60", "unshare", "-Urmn", "bash", "run.sh")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace run: %v\n%s", err, out)
	}
	pcap, err := os.ReadFile(filepath.Join(dir, "srv.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(pcap)
	if !strings.Contains(got, "10.10.0.50") || !strings.Contains(got, "> 10.10.0.254.123") && !strings.Contains(got, "10.10.0.254.123 >") {
		t.Fatalf("no NTP exchange with the VIP was captured:\n%s", got)
	}
	if !regexp.MustCompile(`10\.10\.0\.254\.123 > 10\.10\.0\.50\.\d+: NTPv4, Server`).MatchString(got) {
		t.Errorf("chrony did not answer from the VIP:\n%s", got)
	}
}
