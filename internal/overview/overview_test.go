// SPDX-License-Identifier: GPL-2.0-only

package overview

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, s := range files {
		f := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// R-API-27: one sample reads each zone's interface counters, the CPU and memory lines, the conntrack fill and the filesystems that are mount points.
func TestRead_RAPI27_HostAndZoneCounters(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"/sys/class/net/wan0/statistics/rx_bytes": "1000\n",
		"/sys/class/net/wan0/statistics/tx_bytes": "200\n",
		"/sys/class/net/lan0/statistics/rx_bytes": "5\n", // no tx_bytes: the link is left out
		"/proc/stat":    "cpu  100 0 50 800 50 0 0 0 30 0\ncpu0 1 2 3 4\n",
		"/proc/meminfo": "MemTotal:       2048 kB\nMemFree:  10 kB\nMemAvailable:   1024 kB\n",
		"/proc/mounts":  "/dev/sda2 / ext4 rw 0 0\n/dev/sda1 /boot vfat rw 0 0\n",
		"/proc/sys/net/netfilter/nf_conntrack_count": "42\n",
		"/proc/sys/net/netfilter/nf_conntrack_max":   "65536\n",
	})
	r := &Reader{Root: root, Statfs: func(p string) (Disk, error) {
		if p == "/boot" {
			return Disk{}, errors.New("unreadable")
		}
		return Disk{Size: 100, Used: 40, Avail: 55}, nil
	}}
	now := time.Unix(1000, 0)
	got := r.Read(now, []string{"wan0", "lan0", "../etc", ""})
	tests := []struct {
		name string
		ok   bool
	}{
		{"wan0 counters", got.Links["wan0"] == Counters{1000, 200}},
		{"a link without tx is left out", len(got.Links) == 1},
		{"cpu total is the first eight fields", got.CPUTotal == 1000},
		{"cpu busy leaves out idle and iowait", got.CPUBusy == 150},
		{"memory total in bytes", got.MemTotal == 2048*1024},
		{"memory available in bytes", got.MemAvail == 1024*1024},
		{"conntrack", got.Conntrack == 42 && got.ConnMax == 65536},
		{"only / is shown: /boot is unreadable and /var not a mount point", len(got.Disks) == 1 && got.Disks[0] == Disk{"/", 100, 40, 55}},
		{"time", got.Time.Equal(now)},
	}
	for _, tc := range tests {
		if !tc.ok {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// R-API-27: the view is rates between samples; a counter that went back is null, not a spike; the history keeps only Cap samples.
func TestHistory_RAPI27_RatesResetsAndCap(t *testing.T) {
	t0 := time.Unix(1000, 0)
	raw := func(s int, rx, tx, busy, total uint64) Raw {
		return Raw{Time: t0.Add(time.Duration(s) * time.Second), Links: map[string]Counters{"wan0": {rx, tx}},
			CPUBusy: busy, CPUTotal: total, MemTotal: 1000, MemAvail: 250, Conntrack: 7, ConnMax: 100,
			Disks: []Disk{{"/", 10, 5, 5}}}
	}
	h := &History{Cap: 4}
	zones := []Zone{{Name: "wan", Iface: "wan0", Internet: true}, {Name: "home", Iface: "lan0"}}
	for _, r := range []Raw{
		raw(0, 0, 0, 0, 0),
		raw(10, 1000, 100, 50, 100),
		raw(20, 3000, 200, 50, 200),
		raw(30, 10, 300, 150, 300), // rx went back: the interface was reset
		raw(40, 1010, 400, 250, 400),
	} {
		h.Add(zones, r)
	}
	v := h.View()
	val := func(s Series, i int) float64 {
		if i >= len(s) || s[i] == nil {
			return -1
		}
		return *s[i]
	}
	tests := []struct {
		name      string
		got, want float64
	}{
		{"cap: 4 samples, 3 intervals", float64(len(v.Times)), 3},
		{"first interval ends at 20 s", float64(v.Times[0]), 1020},
		{"wan rx 2000 bytes in 10 s", val(v.Zones[0].Rx, 0), 200},
		{"wan tx", val(v.Zones[0].Tx, 0), 10},
		{"a counter that went back is null", val(v.Zones[0].Rx, 1), -1},
		{"and the next interval counts again", val(v.Zones[0].Rx, 2), 100},
		{"a zone whose interface was not read is null", val(v.Zones[1].Rx, 0), -1},
		{"cpu idle interval", val(v.CPU, 0), 0},
		{"cpu busy interval", val(v.CPU, 1), 100},
		{"memory used", val(v.MemUsed, 0), 750},
		{"conntrack", val(v.Conntrack, 0), 7},
		{"conntrack max", float64(v.ConnMax), 100},
		{"memory total", float64(v.MemTotal), 1000},
		{"disks from the newest sample", float64(len(v.Disks)), 1},
		{"interval", v.Interval, 10},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	if e := (&History{}).View(); e.Times == nil || e.Zones == nil || e.CPU == nil || e.Disks == nil {
		t.Errorf("an empty history must give empty lists, not null: %+v", e)
	}
}
