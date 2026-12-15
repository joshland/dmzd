// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

func ifRun(t *testing.T, root string, run *apply.FakeRunner, argv ...string) (int, string, string) {
	t.Helper()
	if run == nil {
		run = &apply.FakeRunner{}
	}
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: run,
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		},
		Now: time.Now, Ctx: context.Background()}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{IfconfigSpec()}}, append([]string{"ifconfig"}, argv...))
	return rc, out.String(), errb.String()
}

// TestIfconfig_RCLI116_Table: one table with a header; each device with its link, speed, driver, MAC, role and the name it gets; a free device is
// free; a device a workstation document names but no MAC binds yet says so; the bare command is `show`.
func TestIfconfig_RCLI116_Table(t *testing.T) {
	root, cfg := bed(t)
	d := filepath.Join(root, "sys/class/net/enp1s0")
	_ = os.WriteFile(filepath.Join(d, "carrier"), []byte("1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(d, "speed"), []byte("1000\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(d, "device"), 0o755)
	_ = os.Symlink("../../../bus/pci/drivers/virtio_net", filepath.Join(d, "device", "driver"))
	rc, out, e := ifRun(t, root, nil)
	if rc != 0 {
		t.Fatalf("%d %s", rc, e)
	}
	lines := strings.Split(out, "\n")
	if f := strings.Fields(lines[0]); strings.Join(f, " ") != "DEVICE LINK SPEED DRIVER MAC ROLE NAME" {
		t.Errorf("header %q", lines[0])
	}
	row := func(dev string) string {
		for _, l := range lines {
			if strings.HasPrefix(l, dev+" ") {
				return strings.Join(strings.Fields(l), " ")
			}
		}
		return ""
	}
	if got := row("enp1s0"); got != "enp1s0 up 1G virtio_net aa:bb:cc:dd:ee:01 wan wan0 (at takeover)" {
		t.Errorf("enp1s0 row %q", got)
	}
	if got := row("enp3s0"); got != "enp3s0 down - - aa:bb:cc:dd:ee:03 free -" {
		t.Errorf("enp3s0 row %q", got)
	}
	if _, show, _ := ifRun(t, root, nil, "show"); show != out {
		t.Error("show differs from the bare command")
	}
	// a document made on a workstation: the LAN names enp3s0 by device
	b, _ := os.ReadFile(cfg)
	_ = os.WriteFile(cfg, []byte(strings.Replace(string(b), `mac: "aa:bb:cc:dd:ee:02"`, "name: enp3s0", 1)), 0o640)
	_, out, _ = ifRun(t, root, nil)
	if !strings.Contains(out, "lan (by name: adopt to bind)") {
		t.Errorf("the placeholder is not shown:\n%s", out)
	}
}

// TestIfconfig_RCLI116_Adopt: `adopt DEVICE ROLE` (and `rename`, the same) writes the device's MAC for the role and replaces a device name
// placeholder; the reversed order is named.
func TestIfconfig_RCLI116_Adopt(t *testing.T) {
	root, cfg := bed(t)
	if rc, out, e := ifRun(t, root, nil, "adopt", "enp3s0", "lan", "--no-apply"); rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	if got := macOf(t, cfg, "lan"); got != "aa:bb:cc:dd:ee:03" {
		t.Errorf("lan mac %s", got)
	}
	if rc, out, e := ifRun(t, root, nil, "rename", "enp4s0", "lan", "--no-apply"); rc != 0 || macOf(t, cfg, "lan") != "aa:bb:cc:dd:ee:04" {
		t.Fatalf("rename: %d\n%s\n%s", rc, out, e)
	}
	if rc, _, e := ifRun(t, root, nil, "adopt", "lan", "enp3s0", "--no-apply"); rc == 0 || !strings.Contains(e, "the NIC comes first: dmzctl ifconfig adopt enp3s0 ROLE") {
		t.Errorf("reversed: %d %s", rc, e)
	}
	b, _ := os.ReadFile(cfg)
	_ = os.WriteFile(cfg, []byte(strings.Replace(string(b), `mac: "aa:bb:cc:dd:ee:04"`, "name: enp3s0", 1)), 0o640)
	if rc, out, e := ifRun(t, root, nil, "adopt", "enp3s0", "lan", "--no-apply"); rc != 0 {
		t.Fatalf("placeholder: %d\n%s\n%s", rc, out, e)
	}
	if b, _ := os.ReadFile(cfg); strings.Contains(string(b), "name: enp3s0") || macOf(t, cfg, "lan") != "aa:bb:cc:dd:ee:03" {
		t.Errorf("the placeholder is kept beside the MAC:\n%s", b)
	}
}

// TestIfconfig_RCLI116_Takeover: on a managed box the named devices get their roles' names now and no other device is touched; a device that holds no
// role, or that only a placeholder names, is refused with the adopt command; a waiting takeover refuses; on a box not yet managed it is the whole
// takeover (shown with --dry-run).
func TestIfconfig_RCLI116_Takeover(t *testing.T) {
	defer func(f func(*cli.Ctx) (bool, bool)) { managedFn = f }(managedFn)
	root, _ := bed(t)
	managedFn = func(*cli.Ctx) (bool, bool) { return true, false }
	run := &apply.FakeRunner{}
	rc, out, e := ifRun(t, root, run, "takeover", "enp2s0", "--yes")
	if rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	got := strings.Join(ipLog(run), "\n")
	if !strings.Contains(got, "ip link set dev enp2s0 name lan0") || strings.Contains(got, "enp1s0") {
		t.Errorf("renames:\n%s", got)
	}
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"takeover", "enp3s0"}, "enp3s0 holds no role: dmzctl ifconfig adopt enp3s0 ROLE first"},
		{[]string{"takeover", "eth9"}, "eth9: no such device"},
	} {
		if rc, _, e := ifRun(t, root, nil, tc.argv...); rc == 0 || !strings.Contains(e, tc.want) {
			t.Errorf("%v: %d %s", tc.argv, rc, e)
		}
	}
	managedFn = func(*cli.Ctx) (bool, bool) { return false, true }
	if rc, _, e := ifRun(t, root, nil, "takeover", "enp2s0"); rc == 0 || !strings.Contains(e, "waiting for its confirm") {
		t.Errorf("pending: %d %s", rc, e)
	}
	managedFn = func(*cli.Ctx) (bool, bool) { return false, false }
	if rc, out, e := ifRun(t, root, nil, "takeover", "enp2s0", "--dry-run"); rc != 0 || !strings.Contains(out, "would run dmzctl host takeover --rename-links") {
		t.Errorf("unmanaged: %d %s %s", rc, out, e)
	}
}
