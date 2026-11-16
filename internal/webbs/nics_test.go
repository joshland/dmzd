// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeNIC makes a sysfs-like directory for one interface. device=false makes it a virtual one.
func fakeNIC(t *testing.T, root, name, mac, carrier, state string, device bool) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"address": mac + "\n", "operstate": state + "\n"}
	if carrier != "" {
		files["carrier"] = carrier + "\n"
	}
	for k, v := range files {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if device {
		if err := os.MkdirAll(filepath.Join(dir, "device"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// TestListNICs_NameMACAndLink_RWEB12: the interface list shows the physical NICs by name, MAC and link presence; a virtual interface,
// loopback and a port without a carrier file are handled.
func TestListNICs_NameMACAndLink_RWEB12(t *testing.T) {
	root := t.TempDir()
	fakeNIC(t, root, "wan0", "AA:BB:CC:DD:EE:01", "1", "up", true)
	fakeNIC(t, root, "lan0", "aa:bb:cc:dd:ee:02", "0", "down", true)
	fakeNIC(t, root, "ha0", "aa:bb:cc:dd:ee:03", "", "down", true) // down: no carrier file
	fakeNIC(t, root, "br0", "aa:bb:cc:dd:ee:04", "1", "up", false) // virtual
	fakeNIC(t, root, "lo", "00:00:00:00:00:00", "1", "unknown", false)
	nics, err := ListNICs(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []NIC{
		{Name: "ha0", MAC: "aa:bb:cc:dd:ee:03", Carrier: false, State: "down"},
		{Name: "lan0", MAC: "aa:bb:cc:dd:ee:02", Carrier: false, State: "down"},
		{Name: "wan0", MAC: "aa:bb:cc:dd:ee:01", Carrier: true, State: "up"},
	}
	if len(nics) != len(want) {
		t.Fatalf("got %v, want %v", nics, want)
	}
	for i := range want {
		if nics[i] != want[i] {
			t.Errorf("%d: got %+v, want %+v", i, nics[i], want[i])
		}
	}
	if n, ok := NICByMAC(nics, "AA:BB:CC:DD:EE:01"); !ok || n.Name != "wan0" {
		t.Errorf("NICByMAC: %+v %v", n, ok)
	}
}
