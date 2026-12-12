// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestARPFrames_RELECT15_Layout: both gratuitous ARP forms name the VIP as sender and target, the request with a zero target MAC, the reply with
// the sender's, broadcast.
func TestARPFrames_RELECT15_Layout(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	ip := netip.MustParseAddr("10.30.0.2").As4()
	fr := ARPFrames(mac, ip)
	for i, tc := range []struct {
		op  byte
		tha []byte
	}{{1, make([]byte, 6)}, {2, mac}} {
		b := fr[i]
		if len(b) != 42 || !bytes.Equal(b[0:6], bytes.Repeat([]byte{0xff}, 6)) || !bytes.Equal(b[6:12], mac) || b[12] != 8 || b[13] != 6 {
			t.Fatalf("frame %d: Ethernet header %x", i, b[:14])
		}
		if b[21] != tc.op || !bytes.Equal(b[22:28], mac) || !bytes.Equal(b[28:32], ip[:]) || !bytes.Equal(b[32:38], tc.tha) || !bytes.Equal(b[38:42], ip[:]) {
			t.Errorf("frame %d (op %d): ARP body %x", i, tc.op, b[14:])
		}
	}
}

// TestNetKernel_RELECT13_KernelExpiresTheVIP runs itself again in a new user and network namespace (no root): the VIP is added through netlink
// with a two-second lifetime, is present, and is gone by the kernel's own expiry shortly after, with nothing removing it (the VIP lease of
// R-ELECT-13: a killed host's VIPs go by themselves); the gratuitous ARP is seen on the far end of a veth pair (R-ELECT-15).
func TestNetKernel_RELECT13_KernelExpiresTheVIP(t *testing.T) {
	if os.Getenv("DMZD_ELECTOR_NETNS") == "1" {
		netnsBody(t)
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not installed")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip is not installed")
	}
	cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestNetKernel_RELECT13_KernelExpiresTheVIP$", "-test.v")
	cmd.Env = append(os.Environ(), "DMZD_ELECTOR_NETNS=1")
	out, err := cmd.CombinedOutput()
	if err != nil && (strings.Contains(string(out), "unshare failed") || strings.Contains(string(out), "Operation not permitted")) {
		t.Skipf("no user namespaces here: %s", strings.TrimSpace(string(out)))
	}
	if err != nil {
		t.Fatalf("in the namespace: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("the namespace run did not pass:\n%s", out)
	}
}

func netnsBody(t *testing.T) {
	for _, c := range [][]string{
		{"link", "add", "lan0", "address", "02:00:00:00:00:0a", "type", "veth", "peer", "name", "cli0"},
		{"link", "set", "lan0", "up"}, {"link", "set", "cli0", "up"},
	} {
		if out, err := exec.Command("ip", c...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", c, err, out)
		}
	}
	k, err := OpenKernel(t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Carrier("lan0") {
		t.Error("lan0 has no carrier after both ends are up")
	}
	// the far end listens for ARP before the announcement
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(0x0806)))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	cli, _ := net.InterfaceByName("cli0")
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(0x0806), Ifindex: cli.Index}); err != nil {
		t.Fatal(err)
	}
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	v := VIP{netip.MustParsePrefix("10.30.0.2/24"), "lan0"}
	if err := k.SetAddr(v, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		out, _ := exec.Command("ip", "-4", "-o", "addr", "show", "dev", "lan0").CombinedOutput()
		return strings.Contains(string(out), "10.30.0.2/24")
	}
	if !has() {
		t.Fatal("the VIP is not on lan0 after SetAddr")
	}
	if err := SendGARP(v); err != nil {
		t.Fatal(err)
	}
	ops := map[byte]bool{}
	buf := make([]byte, 128)
	for len(ops) < 2 {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			t.Fatalf("no gratuitous ARP on cli0 (have ops %v): %v", ops, err)
		}
		if n >= 42 && bytes.Equal(buf[28:32], []byte{10, 30, 0, 2}) && bytes.Equal(buf[38:42], []byte{10, 30, 0, 2}) {
			ops[buf[21]] = true
		}
	}
	start := time.Now()
	for has() {
		if time.Since(start) > 5*time.Second {
			t.Fatal("the VIP outlived its two-second lifetime by more than three seconds")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("the kernel removed the VIP %.2f s after the two-second lease began", time.Since(start).Seconds())
	if err := k.SetAddr(v, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := k.DelAddr(v); err != nil || has() {
		t.Errorf("DelAddr: %v, still present %v", err, has())
	}
}

// TestARPProbe_RSPLIT12_GatewayAnswersANodeWithoutIPv4 runs itself in a new user and network namespace: across a veth pair, a device with no IPv4 address
// asks for the gateway's address with an ARP probe and gets the gateway's MAC; an address nobody holds gets no answer. This is the gateway check of a split-ha node
// before it holds a slice's VIP (R-SPLIT-12).
func TestARPProbe_RSPLIT12_GatewayAnswersANodeWithoutIPv4(t *testing.T) {
	if os.Getenv("DMZD_ELECTOR_NETNS") == "probe" {
		for _, c := range [][]string{
			{"link", "add", "wan0", "type", "veth", "peer", "name", "isp0", "address", "02:00:00:00:00:01"},
			{"link", "set", "wan0", "up"}, {"link", "set", "isp0", "up"},
			{"addr", "add", "203.0.113.1/29", "dev", "isp0"},
		} {
			if out, err := exec.Command("ip", c...).CombinedOutput(); err != nil {
				t.Fatalf("ip %v: %v %s", c, err, out)
			}
		}
		mac, err := ARPProbe("wan0", netip.MustParseAddr("203.0.113.1"), 5*time.Second)
		if err != nil || mac.String() != "02:00:00:00:00:01" {
			t.Fatalf("probe of the gateway: %v %v", mac, err)
		}
		if mac, err := ARPProbe("wan0", netip.MustParseAddr("203.0.113.6"), 1500*time.Millisecond); err == nil {
			t.Errorf("an address nobody holds answered: %v", mac)
		}
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not installed")
	}
	cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestARPProbe_RSPLIT12_GatewayAnswersANodeWithoutIPv4$", "-test.v")
	cmd.Env = append(os.Environ(), "DMZD_ELECTOR_NETNS=probe")
	out, err := cmd.CombinedOutput()
	if err != nil && (strings.Contains(string(out), "unshare failed") || strings.Contains(string(out), "Operation not permitted")) {
		t.Skipf("no user namespaces here: %s", strings.TrimSpace(string(out)))
	}
	if err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("in the namespace: %v\n%s", err, out)
	}
}
