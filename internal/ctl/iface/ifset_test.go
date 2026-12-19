// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestIfconfig_RCLI117_SetAndUnset: `ifconfig set DEVICE CIDR...` writes the device's interfaces entry (matched by MAC, named as the device is named,
// exactly the addresses given, the routes of --route), a second set replaces the addresses, the table shows the role `interface`, and `unset`
// removes the entry. A device that holds a role is refused with the command that does it, and a box dmzd does not manage yet is refused.
func TestIfconfig_RCLI117_SetAndUnset(t *testing.T) {
	defer func(f func(*cli.Ctx) (bool, bool)) { managedFn = f }(managedFn)
	managedFn = func(*cli.Ctx) (bool, bool) { return true, false }
	root, cfg := bed(t)
	b, _ := os.ReadFile(cfg)
	if !strings.Contains(string(b), "schema_version: 2") {
		_ = os.WriteFile(cfg, []byte("schema_version: 2\n"+string(b)), 0o640)
	}
	if rc, out, e := ifRun(t, root, nil, "set", "enp3s0", "10.20.0.1/24", "2001:db8:20::1/64", "--route", "10.30.0.0/16,10.20.0.254", "--no-apply"); rc != 0 {
		t.Fatalf("set: %d\n%s\n%s", rc, out, e)
	}
	m := loadValid(t, cfg)
	l, _ := get(m, "interfaces").([]any)
	if len(l) != 1 {
		t.Fatalf("interfaces: %v", l)
	}
	e := l[0].(*config.Map)
	if get(e, "name") != "enp3s0" || ifMAC(e) != "aa:bb:cc:dd:ee:03" {
		t.Errorf("entry name %v mac %s", get(e, "name"), ifMAC(e))
	}
	if a, _ := get(e, "addresses").([]any); len(a) != 2 || a[0] != "10.20.0.1/24" || a[1] != "2001:db8:20::1/64" {
		t.Errorf("addresses %v", get(e, "addresses"))
	}
	if r, _ := get(e, "routes").([]any); len(r) != 1 || get(r[0].(*config.Map), "to") != "10.30.0.0/16" || get(r[0].(*config.Map), "via") != "10.20.0.254" {
		t.Errorf("routes %v", get(e, "routes"))
	}
	if rc, _, e := ifRun(t, root, nil, "set", "enp3s0", "10.21.0.1/24", "--no-apply"); rc != 0 {
		t.Fatalf("second set: %d %s", rc, e)
	}
	e = get(loadValid(t, cfg), "interfaces").([]any)[0].(*config.Map)
	if a, _ := get(e, "addresses").([]any); len(a) != 1 || a[0] != "10.21.0.1/24" || get(e, "routes") != nil {
		t.Errorf("a second set replaces: %v %v", get(e, "addresses"), get(e, "routes"))
	}
	if _, out, _ := ifRun(t, root, nil); !strings.Contains(strings.Join(strings.Fields(out), " "), "aa:bb:cc:dd:ee:03 interface enp3s0") {
		t.Errorf("the table does not show the interface:\n%s", out)
	}
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"set", "enp1s0", "10.40.0.1/24"}, "enp1s0 is the wan: dmzctl addr add wan CIDR"},
		{[]string{"set", "enp4s0", "10.40.0.1"}, "10.40.0.1 is not an address with a prefix"},
		{[]string{"set", "eth9", "10.40.0.1/24"}, "eth9: no such NIC"},
		{[]string{"set", "enp4s0", "10.40.0.1/24", "--route", "10.50.0.0/16"}, "--route 10.50.0.0/16: give NET,VIA"},
		{[]string{"unset", "enp4s0"}, "enp4s0 is no plain interface"},
	} {
		if rc, _, e := ifRun(t, root, nil, append(tc.argv, "--no-apply")...); rc == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%v: %d %s", tc.argv, rc, e)
		}
	}
	if rc, _, e := ifRun(t, root, nil, "unset", "enp3s0", "--no-apply"); rc != 0 {
		t.Fatalf("unset: %d %s", rc, e)
	}
	if _, has := loadValid(t, cfg).Get("interfaces"); has {
		t.Error("unset left the interfaces key")
	}
	managedFn = func(*cli.Ctx) (bool, bool) { return false, false }
	if rc, _, e := ifRun(t, root, nil, "set", "enp3s0", "10.20.0.1/24", "--no-apply"); rc == 0 || !strings.Contains(e, "does not manage this box's interfaces yet") {
		t.Errorf("unmanaged: %d %s", rc, e)
	}
}
