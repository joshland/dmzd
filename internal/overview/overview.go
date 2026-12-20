// SPDX-License-Identifier: GPL-2.0-only

// Package overview keeps the short history the web page's landing view draws (R-API-27, Q-WEB-15): each zone's traffic, the CPU, the memory, the
// filesystems' fill and the conntrack table, sampled by dmzd itself and kept in memory only. Prometheus and Grafana keep the long history; this is
// what a box without them shows.
package overview

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultEvery is the sampling interval, and DefaultCap the samples kept: one hour of intervals.
const (
	DefaultEvery = 10 * time.Second
	DefaultCap   = 361
)

// DefaultMounts are the filesystems shown, each only when it is a mount point of its own ("/" always).
var DefaultMounts = []string{"/", "/boot", "/var", "/var/log", "/var/lib/dmz"}

// Zone is one network of the document and the interface it is on.
type Zone struct {
	Name     string
	Iface    string
	Internet bool // the internet side: the WAN and each uplink (R-MWAN-1)
}

// Counters are an interface's byte counters.
type Counters struct{ Rx, Tx uint64 }

// Disk is one filesystem's size and use.
type Disk struct {
	Path  string `json:"path"`
	Size  uint64 `json:"size_bytes"`
	Used  uint64 `json:"used_bytes"`
	Avail uint64 `json:"avail_bytes"`
}

// Raw is one sample as read. A source that could not be read is left at zero (a link: absent from Links).
type Raw struct {
	Time               time.Time
	Links              map[string]Counters
	CPUBusy, CPUTotal  uint64 // jiffies since boot, all CPUs
	MemTotal, MemAvail uint64 // bytes
	Disks              []Disk
	Conntrack, ConnMax uint64
}

// Reader reads a Raw from the host. Root prefixes every path (tests); Statfs replaces the statfs call (tests).
type Reader struct {
	Root   string
	Mounts []string
	Statfs func(path string) (Disk, error)
}

func (r *Reader) path(p string) string { return filepath.Join(r.Root, p) }

func (r *Reader) readUint(p string) (uint64, bool) {
	b, err := os.ReadFile(r.path(p))
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

// Read takes one sample of the named interfaces and the host.
func (r *Reader) Read(now time.Time, ifaces []string) Raw {
	raw := Raw{Time: now, Links: map[string]Counters{}}
	for _, ifc := range ifaces {
		if ifc == "" || strings.ContainsAny(ifc, "/.") {
			continue
		}
		base := "/sys/class/net/" + ifc + "/statistics/"
		rx, ok1 := r.readUint(base + "rx_bytes")
		tx, ok2 := r.readUint(base + "tx_bytes")
		if ok1 && ok2 {
			raw.Links[ifc] = Counters{rx, tx}
		}
	}
	if b, err := os.ReadFile(r.path("/proc/stat")); err == nil {
		raw.CPUBusy, raw.CPUTotal = cpuLine(b)
	}
	if b, err := os.ReadFile(r.path("/proc/meminfo")); err == nil {
		raw.MemTotal, raw.MemAvail = memInfo(b)
	}
	raw.Disks = r.disks()
	raw.Conntrack, _ = r.readUint("/proc/sys/net/netfilter/nf_conntrack_count")
	raw.ConnMax, _ = r.readUint("/proc/sys/net/netfilter/nf_conntrack_max")
	return raw
}

// cpuLine reads the "cpu" line of /proc/stat: the total of user, nice, system, idle, iowait, irq, softirq and steal (guest time is already in user),
// and the busy part, the total less idle and iowait.
func cpuLine(b []byte) (busy, total uint64) {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0
	}
	var v [8]uint64
	for i := 0; i < 8 && i+1 < len(f); i++ {
		v[i], _ = strconv.ParseUint(f[i+1], 10, 64)
	}
	for _, x := range v {
		total += x
	}
	return total - v[3] - v[4], total
}

func memInfo(b []byte) (total, avail uint64) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			avail = v * 1024
		}
	}
	return total, avail
}

func (r *Reader) disks() []Disk {
	mounts := r.Mounts
	if mounts == nil {
		mounts = DefaultMounts
	}
	points := map[string]bool{"/": true}
	if b, err := os.ReadFile(r.path("/proc/mounts")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				points[f[1]] = true
			}
		}
	}
	statfs := r.Statfs
	if statfs == nil {
		statfs = r.statfs
	}
	var out []Disk
	for _, m := range mounts {
		if !points[m] {
			continue
		}
		if d, err := statfs(m); err == nil {
			d.Path = m
			out = append(out, d)
		}
	}
	return out
}

func (r *Reader) statfs(p string) (Disk, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(r.path(p), &st); err != nil {
		return Disk{}, err
	}
	bs := uint64(st.Bsize)
	return Disk{Size: st.Blocks * bs, Used: (st.Blocks - st.Bfree) * bs, Avail: st.Bavail * bs}, nil
}

// History is the last Cap samples. Safe for concurrent use.
type History struct {
	Cap   int
	Every time.Duration

	mu    sync.Mutex
	zones []Zone
	raws  []Raw
}

// Add keeps one sample and the zones it was read for (the document may change between samples; the view shows the newest zones).
func (h *History) Add(zones []Zone, r Raw) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.Cap
	if c <= 0 {
		c = DefaultCap
	}
	h.zones = append([]Zone(nil), zones...)
	h.raws = append(h.raws, r)
	if n := len(h.raws) - c; n > 0 {
		h.raws = append([]Raw(nil), h.raws[n:]...)
	}
}

// Series is one value per interval; null where it cannot be told (a counter that went back, a source not read).
type Series []*float64

// ZoneView is one zone's traffic, in bytes per second as the box sees its interface: rx is what the network sends to the box, tx what the box sends to it.
type ZoneView struct {
	Zone     string `json:"zone"`
	Iface    string `json:"iface"`
	Internet bool   `json:"internet"` // the WAN or an uplink: its rx is what comes in from the internet
	Rx       Series `json:"rx_bytes_per_second"`
	Tx       Series `json:"tx_bytes_per_second"`
}

// View is the JSON of GET /v1/overview.
type View struct {
	Interval  float64    `json:"interval_seconds"`
	Times     []int64    `json:"times"` // unix seconds, the end of each interval
	Zones     []ZoneView `json:"zones"`
	CPU       Series     `json:"cpu_percent"`
	MemTotal  uint64     `json:"memory_total_bytes"`
	MemUsed   Series     `json:"memory_used_bytes"`
	Disks     []Disk     `json:"disks"`
	ConnMax   uint64     `json:"conntrack_max"`
	Conntrack Series     `json:"conntrack_entries"`
}

func num(v float64) *float64 { return &v }

// View computes the rates between consecutive samples.
func (h *History) View() View {
	h.mu.Lock()
	defer h.mu.Unlock()
	every := h.Every
	if every <= 0 {
		every = DefaultEvery
	}
	v := View{Interval: every.Seconds(), Times: []int64{}, Zones: []ZoneView{}, CPU: Series{}, MemUsed: Series{}, Disks: []Disk{}, Conntrack: Series{}}
	for _, z := range h.zones {
		v.Zones = append(v.Zones, ZoneView{Zone: z.Name, Iface: z.Iface, Internet: z.Internet, Rx: Series{}, Tx: Series{}})
	}
	if len(h.raws) == 0 {
		return v
	}
	last := h.raws[len(h.raws)-1]
	if last.Disks != nil {
		v.Disks = last.Disks
	}
	v.MemTotal, v.ConnMax = last.MemTotal, last.ConnMax
	for i := 1; i < len(h.raws); i++ {
		a, b := h.raws[i-1], h.raws[i]
		dt := b.Time.Sub(a.Time).Seconds()
		v.Times = append(v.Times, b.Time.Unix())
		rate := func(x, y uint64, okx, oky bool) *float64 {
			if !okx || !oky || dt <= 0 || y < x {
				return nil
			}
			return num(float64(y-x) / dt)
		}
		for j := range v.Zones {
			ca, oka := a.Links[v.Zones[j].Iface]
			cb, okb := b.Links[v.Zones[j].Iface]
			v.Zones[j].Rx = append(v.Zones[j].Rx, rate(ca.Rx, cb.Rx, oka, okb))
			v.Zones[j].Tx = append(v.Zones[j].Tx, rate(ca.Tx, cb.Tx, oka, okb))
		}
		var cpu *float64
		if b.CPUTotal > a.CPUTotal && b.CPUBusy >= a.CPUBusy {
			cpu = num(100 * float64(b.CPUBusy-a.CPUBusy) / float64(b.CPUTotal-a.CPUTotal))
		}
		v.CPU = append(v.CPU, cpu)
		var mem *float64
		if b.MemTotal > 0 && b.MemAvail <= b.MemTotal {
			mem = num(float64(b.MemTotal - b.MemAvail))
		}
		v.MemUsed = append(v.MemUsed, mem)
		var ct *float64
		if b.ConnMax > 0 {
			ct = num(float64(b.Conntrack))
		}
		v.Conntrack = append(v.Conntrack, ct)
	}
	return v
}
