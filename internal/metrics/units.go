// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// Per-unit resources and dmzd's own storage (R-API-16): what each managed service (and dmzd itself) costs, read from its systemd cgroup (cgroup v2,
// the unit's directory under system.slice) and from systemd's restart counter; and how big the directories that grow on a firewall are.

// cgroupDir is the unit's cgroup below /sys/fs/cgroup: system.slice/<unit>, or for an instance of a template unit (a@b.service) the template's
// slice, system.slice/system-<a, systemd-escaped>.slice/<unit>.
func cgroupDir(unit string) string {
	if at := strings.Index(unit, "@"); at > 0 {
		return "/sys/fs/cgroup/system.slice/system-" + strings.ReplaceAll(unit[:at], "-", `\x2d`) + ".slice/" + unit
	}
	return "/sys/fs/cgroup/system.slice/" + unit
}

// keyed reads a "key value" file (cpu.stat, memory.events) into a map.
func (s *Source) keyed(p string) map[string]float64 {
	f, err := os.Open(s.path(p))
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]float64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok {
			continue
		}
		if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			out[k] = n
		}
	}
	return out
}

// ioBytes sums rbytes and wbytes over the devices of an io.stat file.
func (s *Source) ioBytes(p string) (rd, wr float64, ok bool) {
	b, err := os.ReadFile(s.path(p))
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		for _, f := range strings.Fields(line) {
			k, v, found := strings.Cut(f, "=")
			if !found {
				continue
			}
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			switch k {
			case "rbytes":
				rd += n
			case "wbytes":
				wr += n
			}
		}
	}
	return rd, wr, true
}

// pressureSome is the "some" line's total (microseconds) of a cgroup pressure file.
func (s *Source) pressureSome(p string) (float64, bool) {
	b, err := os.ReadFile(s.path(p))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(f, "total="); ok {
				n, err := strconv.ParseFloat(v, 64)
				return n, err == nil
			}
		}
	}
	return 0, false
}

// unitResources adds the dmz_unit_* samples for each unit that has a cgroup (a timer, or a oneshot between its runs, has none and is left out).
func (s *Source) unitResources(ctx context.Context, units []string, add func(string, float64, ...string)) {
	var present []string
	for _, u := range units {
		dir := cgroupDir(u)
		if _, err := os.Stat(s.path(dir)); err != nil {
			continue
		}
		present = append(present, u)
		if c := s.keyed(dir + "/cpu.stat"); c != nil {
			add("dmz_unit_cpu_user_seconds_total", c["user_usec"]/1e6, "unit", u)
			add("dmz_unit_cpu_system_seconds_total", c["system_usec"]/1e6, "unit", u)
		}
		if v, ok := s.readInt(dir + "/memory.current"); ok {
			add("dmz_unit_memory_bytes", v, "unit", u)
		}
		if v, ok := s.readInt(dir + "/memory.peak"); ok {
			add("dmz_unit_memory_peak_bytes", v, "unit", u)
		}
		if v, ok := s.readInt(dir + "/memory.swap.current"); ok {
			add("dmz_unit_swap_bytes", v, "unit", u)
		}
		if e := s.keyed(dir + "/memory.events"); e != nil {
			add("dmz_unit_oom_kills_total", e["oom_kill"], "unit", u)
		}
		if v, ok := s.readInt(dir + "/pids.current"); ok {
			add("dmz_unit_tasks", v, "unit", u)
		}
		if rd, wr, ok := s.ioBytes(dir + "/io.stat"); ok {
			add("dmz_unit_io_read_bytes_total", rd, "unit", u)
			add("dmz_unit_io_write_bytes_total", wr, "unit", u)
		}
		for _, res := range []string{"cpu", "memory", "io"} {
			if v, ok := s.pressureSome(dir + "/" + res + ".pressure"); ok {
				add("dmz_unit_pressure_waiting_seconds_total", v/1e6, "unit", u, "resource", res)
			}
		}
	}
	if len(present) == 0 || s.Run == nil {
		return
	}
	r := s.Run.Run(ctx, apply.Cmd{Argv: append([]string{"systemctl", "show", "-p", "Id", "-p", "NRestarts"}, present...)})
	if !r.OK() {
		return
	}
	for _, block := range strings.Split(strings.TrimSpace(r.Stdout), "\n\n") {
		var id string
		n, have := 0.0, false
		for _, line := range strings.Split(block, "\n") {
			if v, ok := strings.CutPrefix(line, "Id="); ok {
				id = v
			}
			if v, ok := strings.CutPrefix(line, "NRestarts="); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					n, have = f, true
				}
			}
		}
		for _, u := range present { // systemctl prints the unit's own Id, which can differ from an alias asked for: keep the name asked for
			if u == id && have {
				add("dmz_unit_restarts_total", n, "unit", u)
			}
		}
	}
}

// StorageDirs are the directories whose size is reported (R-API-16): dmzd's state (restore points, backups, the lease ledger), its logs, its config,
// the journal and pacman's package cache, the ones that fill a firewall's disk.
var StorageDirs = []string{"/var/lib/dmz", "/var/log/dmz", "/etc/dmz", "/var/log/journal", "/var/cache/pacman/pkg"}

// storageEvery is how long a size stays cached: walking the trees on every scrape would cost more than the answer is worth.
const storageEvery = 5 * time.Minute

type storageCache struct {
	mu    sync.Mutex
	when  time.Time
	sizes map[string]float64 // absent: the directory does not exist
	files map[string]float64
}

// dirSize walks a tree (without following links) and returns the bytes of its regular files and their number; at most 200000 entries are counted.
func dirSize(root string) (bytes, files float64, ok bool) {
	if _, err := os.Lstat(root); err != nil {
		return 0, 0, false
	}
	n := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		n++
		if n > 200000 {
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				bytes += float64(fi.Size())
				files++
			}
		}
		return nil
	})
	return bytes, files, true
}

func (s *Source) storage(now time.Time, add func(string, float64, ...string)) {
	c := &s.store
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sizes == nil || now.Sub(c.when) >= storageEvery || now.Before(c.when) {
		c.sizes, c.files, c.when = map[string]float64{}, map[string]float64{}, now
		for _, d := range StorageDirs {
			if b, f, ok := dirSize(s.path(d)); ok {
				c.sizes[d], c.files[d] = b, f
			}
		}
	}
	for _, d := range StorageDirs {
		if b, ok := c.sizes[d]; ok {
			add("dmz_dir_bytes", b, "path", d)
			add("dmz_dir_files", c.files[d], "path", d)
		}
	}
}
