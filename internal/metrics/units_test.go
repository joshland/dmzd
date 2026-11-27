// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func writeAt(t *testing.T, root, p, text string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestUnits_RAPI16_ResourcesPerUnit: each managed unit with a cgroup, and dmzd.service itself, gets its CPU (user, system), memory (now, peak, swap),
// OOM kills, tasks, block IO, pressure and systemd restarts; a template instance is found in its slice; a unit without a cgroup (a timer) is left out.
func TestUnits_RAPI16_ResourcesPerUnit(t *testing.T) {
	root := t.TempDir()
	kea := "/sys/fs/cgroup/system.slice/kea-dhcp4.service"
	writeAt(t, root, kea+"/cpu.stat", "usage_usec 3500000\nuser_usec 2000000\nsystem_usec 1500000\n")
	writeAt(t, root, kea+"/memory.current", "52428800\n")
	writeAt(t, root, kea+"/memory.peak", "73400320\n")
	writeAt(t, root, kea+"/memory.swap.current", "0\n")
	writeAt(t, root, kea+"/memory.events", "low 0\nhigh 0\nmax 0\noom 1\noom_kill 1\n")
	writeAt(t, root, kea+"/pids.current", "7\n")
	writeAt(t, root, kea+"/io.stat", "8:0 rbytes=1000 wbytes=4096 rios=1 wios=2 dbytes=0 dios=0\n259:0 rbytes=24 wbytes=4 rios=1 wios=1\n")
	writeAt(t, root, kea+"/cpu.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=250000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n")
	vpn := `/sys/fs/cgroup/system.slice/system-dmz\x2dvpn.slice/dmz-vpn@site1.service`
	writeAt(t, root, vpn+"/memory.current", "1048576\n")
	writeAt(t, root, "/sys/fs/cgroup/system.slice/dmzd.service/memory.current", "30000000\n")
	run := &apply.FakeRunner{}
	run.On(`^systemctl is-active `, apply.Result{Stdout: "active\nactive\nactive\n"})
	run.On(`^systemctl show -p Id -p NRestarts kea-dhcp4.service dmz-vpn@site1.service dmzd.service$`,
		apply.Result{Stdout: "Id=kea-dhcp4.service\nNRestarts=3\n\nId=dmz-vpn@site1.service\nNRestarts=0\n\nId=dmzd.service\nNRestarts=1\n"})
	src := &Source{Run: run, Root: root, Version: "x", Units: func() []string {
		return []string{"kea-dhcp4.service", "dmz-ddns-update.timer", "dmz-vpn@site1.service"}
	}}
	sn := src.Collect(context.Background())
	for _, c := range []struct {
		name  string
		unit  string
		extra []string
		want  float64
	}{
		{"dmz_unit_cpu_user_seconds_total", "kea-dhcp4.service", nil, 2},
		{"dmz_unit_cpu_system_seconds_total", "kea-dhcp4.service", nil, 1.5},
		{"dmz_unit_memory_bytes", "kea-dhcp4.service", nil, 52428800},
		{"dmz_unit_memory_peak_bytes", "kea-dhcp4.service", nil, 73400320},
		{"dmz_unit_oom_kills_total", "kea-dhcp4.service", nil, 1},
		{"dmz_unit_tasks", "kea-dhcp4.service", nil, 7},
		{"dmz_unit_io_read_bytes_total", "kea-dhcp4.service", nil, 1024},
		{"dmz_unit_io_write_bytes_total", "kea-dhcp4.service", nil, 4100},
		{"dmz_unit_pressure_waiting_seconds_total", "kea-dhcp4.service", []string{"resource", "cpu"}, 0.25},
		{"dmz_unit_restarts_total", "kea-dhcp4.service", nil, 3},
		{"dmz_unit_memory_bytes", "dmz-vpn@site1.service", nil, 1048576},
		{"dmz_unit_memory_bytes", "dmzd.service", nil, 30000000},
		{"dmz_unit_restarts_total", "dmzd.service", nil, 1},
	} {
		v, ok := sn.Get(c.name, append([]string{"unit", c.unit}, c.extra...)...)
		if !ok || v != c.want {
			t.Errorf("%s{%s %v} = %v, %v; want %v", c.name, c.unit, c.extra, v, ok, c.want)
		}
	}
	if _, ok := sn.Get("dmz_unit_memory_bytes", "unit", "dmz-ddns-update.timer"); ok {
		t.Error("a timer has resources")
	}
	text := sn.Text()
	if !strings.Contains(text, "# TYPE dmz_unit_cpu_user_seconds_total counter") || !strings.Contains(text, "# TYPE dmz_unit_memory_bytes gauge") {
		t.Errorf("types:\n%s", text)
	}
}

// TestStorage_RAPI16_DirSizesCached: the directories that grow are measured (bytes and files of regular files, links not followed); a missing one
// is left out; the sizes are kept for 5 minutes, then measured again.
func TestStorage_RAPI16_DirSizesCached(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "/var/lib/dmz/restore/a.tar", strings.Repeat("x", 1000))
	writeAt(t, root, "/var/lib/dmz/state.json", "{}")
	os.Symlink("/etc/passwd", filepath.Join(root, "var/lib/dmz/link"))
	now := time.Unix(1764158400, 0)
	src := &Source{Root: root, Version: "x", Now: func() time.Time { return now }}
	sn := src.Collect(context.Background())
	if v, ok := sn.Get("dmz_dir_bytes", "path", "/var/lib/dmz"); !ok || v != 1002 {
		t.Errorf("bytes = %v, %v", v, ok)
	}
	if v, _ := sn.Get("dmz_dir_files", "path", "/var/lib/dmz"); v != 2 {
		t.Errorf("files = %v", v)
	}
	if _, ok := sn.Get("dmz_dir_bytes", "path", "/var/cache/pacman/pkg"); ok {
		t.Error("a missing directory is reported")
	}
	writeAt(t, root, "/var/lib/dmz/more", strings.Repeat("y", 500))
	now = now.Add(time.Minute)
	if v, _ := src.Collect(context.Background()).Get("dmz_dir_bytes", "path", "/var/lib/dmz"); v != 1002 {
		t.Errorf("not cached: %v", v)
	}
	now = now.Add(5 * time.Minute)
	if v, _ := src.Collect(context.Background()).Get("dmz_dir_bytes", "path", "/var/lib/dmz"); v != 1502 {
		t.Errorf("not refreshed: %v", v)
	}
}
