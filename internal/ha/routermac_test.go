// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

const arpTable = `IP address       HW type     Flags       HW address            Mask     Device
10.76.2.9        0x1         0x2         bc:24:11:0b:b3:9e     *        lan0
50.39.176.1      0x1         0x2         F4:B5:2F:A2:1F:C5     *        wan0
50.39.176.7      0x1         0x0         00:00:00:00:00:00     *        wan0
50.39.176.8      0x1         0x2         01:00:5e:00:00:01     *        wan0
`

// R-SW-47: the router's hardware address is taken from a complete entry of the WAN device, in lower case; incomplete, multicast, other-device and absent entries give nothing.
func TestArpMAC_RSW47(t *testing.T) {
	for _, c := range []struct{ ip, dev, want string }{
		{"50.39.176.1", "wan0", "f4:b5:2f:a2:1f:c5"},
		{"50.39.176.1", "lan0", ""}, // another device
		{"50.39.176.7", "wan0", ""}, // incomplete (flags 0x0, zero address)
		{"50.39.176.8", "wan0", ""}, // a multicast address is no router
		{"50.39.176.99", "wan0", ""},
		{"10.76.2.9", "lan0", "bc:24:11:0b:b3:9e"},
	} {
		if got := ArpMAC(arpTable, c.ip, c.dev); got != c.want {
			t.Errorf("ArpMAC(%s, %s) = %q, want %q", c.ip, c.dev, got, c.want)
		}
	}
	if ArpMAC("", "50.39.176.1", "wan0") != "" || ArpMAC("garbage\nmore garbage", "50.39.176.1", "wan0") != "" {
		t.Errorf("an empty or malformed table gives nothing")
	}
}

// R-SW-47: LEASE_ROUTER_MAC is an optional key of the typed record: parsed, lower-cased, written only when known, refused when it is not a unicast address.
func TestLeaseEnv_RSW47_RouterMAC(t *testing.T) {
	base := "LEASE_IP=100.64.77.10\nLEASE_ROUTER=100.64.77.1\n"
	for _, c := range []struct {
		name, text, want string
		ok               bool
	}{
		{"absent", base, "", true},
		{"lower", base + "LEASE_ROUTER_MAC=f4:b5:2f:a2:1f:c5\n", "f4:b5:2f:a2:1f:c5", true},
		{"upper is lower-cased", base + "LEASE_ROUTER_MAC=F4:B5:2F:A2:1F:C5\n", "f4:b5:2f:a2:1f:c5", true},
		{"empty", base + "LEASE_ROUTER_MAC=\n", "", true},
		{"multicast", base + "LEASE_ROUTER_MAC=01:00:5e:00:00:01\n", "", false},
		{"zero", base + "LEASE_ROUTER_MAC=00:00:00:00:00:00\n", "", false},
		{"dashes", base + "LEASE_ROUTER_MAC=f4-b5-2f-a2-1f-c5\n", "", false},
		{"short", base + "LEASE_ROUTER_MAC=f4:b5:2f\n", "", false},
		{"shell", base + "LEASE_ROUTER_MAC=$(reboot)\n", "", false},
		{"twice", base + "LEASE_ROUTER_MAC=f4:b5:2f:a2:1f:c5\nLEASE_ROUTER_MAC=f4:b5:2f:a2:1f:c6\n", "", false},
	} {
		e, err := ParseLeaseEnv(c.text)
		if (err == nil) != c.ok || (c.ok && e.RouterMAC != c.want) {
			t.Errorf("%s: mac %q err %v, want ok=%v mac %q", c.name, e.RouterMAC, err, c.ok, c.want)
		}
	}
	e, _ := ParseLeaseEnv(base)
	if strings.Contains(e.Text(), "ROUTER_MAC") {
		t.Errorf("a record without the MAC writes no such line (older nodes read the file as before): %q", e.Text())
	}
	e.RouterMAC = "f4:b5:2f:a2:1f:c5"
	if !strings.HasSuffix(e.Text(), "LEASE_OBTAINED=0\nLEASE_ROUTER_MAC=f4:b5:2f:a2:1f:c5\n") {
		t.Errorf("the MAC is the last line: %q", e.Text())
	}
}

// R-SW-47: the active node's guard adds the router's hardware address from its neighbour table to the lease it serves, the standby writes it into its env file,
// and a standby whose peer has no entry (or sends nonsense) keeps the env as before.
func TestGuard_RSW47_TheRouterMACTravelsWithTheLease(t *testing.T) {
	a := newTestGuard(t, "primary")
	b := newTestGuard(t, "secondary")
	b.sys.peer = a.guard
	b.clock.set(a.clock.Now())
	a.sys.setFile(paths.DhcpcdLeaseDir+"/wan0.lease", leaseBlob)
	a.sys.setFile(paths.HALeaseEnv, "LEASE_IP=100.64.77.10\nLEASE_PREFIX=24\nLEASE_ROUTER=100.64.77.1\nLEASE_TIME=600\nLEASE_SERVER=\nLEASE_OBTAINED=1700000000\n")
	wan := a.guard.cfg.WANName
	a.sys.setFile("/proc/net/arp", "IP address HW type Flags HW address Mask Device\n100.64.77.1 0x1 0x2 f4:b5:2f:a2:1f:c5 * "+wan+"\n")
	if !b.guard.PullLease() {
		t.Fatal("pull failed")
	}
	got, _ := b.sys.get(paths.HALeaseEnv)
	if want := "LEASE_ROUTER=100.64.77.1\nLEASE_TIME=600\nLEASE_SERVER=\nLEASE_OBTAINED=1700000000\nLEASE_ROUTER_MAC=f4:b5:2f:a2:1f:c5\n"; !strings.HasSuffix(got, want) {
		t.Fatalf("the standby's env lacks the router MAC: %q", got)
	}
	// the entry goes away (an incomplete one): the next pull keeps the env as the file had it, without the key
	a.sys.setFile("/proc/net/arp", "IP address HW type Flags HW address Mask Device\n100.64.77.1 0x1 0x0 00:00:00:00:00:00 * "+wan+"\n")
	if !b.guard.PullLease() {
		t.Fatal("second pull failed")
	}
	got, _ = b.sys.get(paths.HALeaseEnv)
	if strings.Contains(got, "ROUTER_MAC") {
		t.Errorf("no complete entry, yet the env has a MAC: %q", got)
	}
}
