// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func probeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	put := func(p, s string) {
		f := filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(f), 0o755)
		if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("proc/cpuinfo", "processor\t: 0\nmodel name\t: Test CPU @ 2.0GHz\n\nprocessor\t: 1\nmodel name\t: Test CPU @ 2.0GHz\n")
	put("proc/meminfo", "MemTotal:        8192000 kB\nMemFree: 1 kB\n")
	put("etc/passwd", "root:x:0:0::/root:/bin/bash\nprobe:x:1001:1001::/home/probe:/bin/sh\n")
	put("sys/class/net/eth0/carrier", "1\n")
	put("sys/class/net/eth0/speed", "1000\n")
	put("sys/class/net/eth1/carrier", "0\n")
	put("sys/class/net/eth1/speed", "-1\n")
	return root
}

func TestProbe_RWEB58_PrintsTheContractObjectAndNothingElse(t *testing.T) {
	root := probeRoot(t)
	run := &apply.FakeRunner{}
	run.On(`^uname -r`, apply.Result{Stdout: "6.9.1-arch1\n"})
	run.On(`^lsblk`, apply.Result{Stdout: `{"blockdevices":[{"name":"sda","type":"disk","size":500107862016,"mountpoint":null,"children":[{"name":"sda1","type":"part","size":500000000000,"mountpoint":"/"}]},{"name":"loop0","type":"loop","size":100,"mountpoint":null}]}`})
	run.On(`^df -B1 --output=avail /$`, apply.Result{Stdout: "Avail\n250000000000\n"})
	run.On(`^ip -j addr show`, apply.Result{Stdout: `[{"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
{"ifname":"eth0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[{"family":"inet","local":"192.0.2.5","prefixlen":24},{"family":"inet6","local":"fe80::1","prefixlen":64}]},
{"ifname":"eth1","link_type":"ether","address":"aa:bb:cc:00:00:02","addr_info":[]}]`})
	run.On(`^ethtool`, apply.Result{Code: 127, Err: os.ErrNotExist}) // absence of ethtool on the other NIC is tolerated
	run.On(`^ethtool -i eth0`, apply.Result{Stdout: "driver: igb\nversion: 1\n"})
	run.On(`^ethtool -P eth0`, apply.Result{Stdout: "Permanent address: AA:BB:CC:00:00:AA\n"})
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Runner: run, Ctx: context.Background(),
		Env: func(k string) string {
			if k == "DMZ_ROOT" {
				return root
			}
			return ""
		}}
	// arguments (what SSH_ORIGINAL_COMMAND would carry) are not read
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, []string{"host", "probe"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("rc %d %s", rc, errb)
	}
	if strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("not exactly one line: %q", out)
	}
	var got ProbeResult
	dec := json.NewDecoder(strings.NewReader(out.String()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	_ = json.Unmarshal(out.Bytes(), &raw)
	for _, k := range []string{"v", "cpu", "mem_mb", "storage", "nics", "kernel", "dmzd", "accounts"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %q", k)
		}
	}
	if got.V != 1 || got.CPU.Model != "Test CPU @ 2.0GHz" || got.CPU.Count != 2 || got.MemMB != 8000 || got.Kernel != "6.9.1-arch1" || got.Dmzd != version.Version {
		t.Errorf("facts: %+v", got)
	}
	if len(got.Storage) != 1 || got.Storage[0].Dev != "/dev/sda" || got.Storage[0].SizeGB != 500.1 || got.Storage[0].FreeGB != 250 {
		t.Errorf("storage: %+v", got.Storage)
	}
	if len(got.NICs) != 2 {
		t.Fatalf("nics: %+v", got.NICs)
	}
	e0, e1 := got.NICs[0], got.NICs[1]
	if e0.Name != "eth0" || e0.MAC != "aa:bb:cc:00:00:aa" || !e0.Link || e0.SpeedMbps != 1000 || e0.Driver != "igb" ||
		len(e0.IPv4) != 1 || e0.IPv4[0] != "192.0.2.5/24" || len(e0.IPv6) != 1 || e0.IPv6[0] != "fe80::1/64" {
		t.Errorf("eth0: %+v", e0)
	}
	if e1.Name != "eth1" || e1.Link || e1.SpeedMbps != 0 || e1.Driver != "" || e1.MAC != "aa:bb:cc:00:00:02" || e1.IPv4 == nil {
		t.Errorf("eth1: %+v", e1)
	}
	if got.Accounts.Installer || !got.Accounts.Probe {
		t.Errorf("accounts: %+v", got.Accounts)
	}
}

func TestProbe_RWEB58_ToleratesMissingTools(t *testing.T) {
	root := t.TempDir()
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Stdin: strings.NewReader(""), Ctx: context.Background(),
		Runner: &apply.FakeRunner{Default: apply.Result{Code: 127, Err: os.ErrNotExist}},
		Env:    func(k string) string { return map[string]string{"DMZ_ROOT": root}[k] }}
	r := CollectProbe(c)
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"storage":[]`) || !strings.Contains(string(b), `"nics":[]`) || r.V != 1 {
		t.Errorf("%s", b)
	}
}
