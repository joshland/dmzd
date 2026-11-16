// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// NIC is one physical network interface as the kernel shows it: its name, its permanent MAC and whether a cable is connected.
type NIC struct {
	Name    string
	MAC     string // lower-case colon form
	Carrier bool   // a link is present (the cable is connected and the port is up)
	State   string // the kernel's operstate: up, down, unknown, ...
}

// ListNICs reads the physical interfaces under sysRoot (normally /sys/class/net). Virtual interfaces (no device behind them),
// loopback and interfaces without a MAC are left out. The list is sorted by name.
func ListNICs(sysRoot string) ([]NIC, error) {
	ents, err := os.ReadDir(sysRoot)
	if err != nil {
		return nil, err
	}
	var out []NIC
	for _, e := range ents {
		name := e.Name()
		if name == "lo" {
			continue
		}
		dir := filepath.Join(sysRoot, name)
		if _, err := os.Stat(filepath.Join(dir, "device")); err != nil {
			continue // virtual: a bridge, a VLAN, a tunnel, a bond
		}
		mac := readTrim(filepath.Join(dir, "address"))
		if !validMAC(mac) {
			continue
		}
		out = append(out, NIC{
			Name:    name,
			MAC:     strings.ToLower(mac),
			Carrier: readTrim(filepath.Join(dir, "carrier")) == "1",
			State:   readTrim(filepath.Join(dir, "operstate")),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// readTrim returns a sysfs file's text, or "" when it cannot be read (a down interface has no carrier file).
func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// NICByMAC returns the interface with that MAC (case-insensitive) from a list, or false.
func NICByMAC(nics []NIC, mac string) (NIC, bool) {
	for _, n := range nics {
		if strings.EqualFold(n.MAC, mac) {
			return n, true
		}
	}
	return NIC{}, false
}
