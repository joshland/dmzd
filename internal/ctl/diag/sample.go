// SPDX-License-Identifier: GPL-2.0-only

package diag

import (
	"os"
	"strconv"
	"strings"
	"time"
)

var timeSecond = time.Second

// snapshot is one reading of the counters that change: CPU time per CPU, interrupts per line, softirqs, softnet drops, device bytes and drops.
type snapshot struct {
	cpu     map[string][]uint64  // "cpu0": user nice system idle iowait irq softirq steal
	irq     map[string]uint64    // "line name": total over CPUs
	softnet [2]uint64            // dropped, time_squeeze (summed over CPUs)
	dev     map[string][4]uint64 // rx bytes, rx drops, tx bytes, tx drops
}

func uints(f []string) []uint64 {
	out := make([]uint64, 0, len(f))
	for _, s := range f {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func (k *collector) read(path string) string {
	b, _ := os.ReadFile(k.c.RP(path))
	return string(b)
}

func (k *collector) snap() snapshot {
	s := snapshot{cpu: map[string][]uint64{}, irq: map[string]uint64{}, dev: map[string][4]uint64{}}
	for _, l := range strings.Split(k.read("/proc/stat"), "\n") {
		f := strings.Fields(l)
		if len(f) > 8 && strings.HasPrefix(f[0], "cpu") {
			s.cpu[f[0]] = uints(f[1:9])
		}
	}
	for i, l := range strings.Split(k.read("/proc/interrupts"), "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 2 {
			continue
		}
		var total uint64
		n := 0
		for _, x := range f[1:] {
			v, err := strconv.ParseUint(x, 10, 64)
			if err != nil {
				break
			}
			total += v
			n++
		}
		s.irq[strings.Join(append([]string{strings.TrimSuffix(f[0], ":")}, f[1+n:]...), " ")] = total
	}
	for _, l := range strings.Split(k.read("/proc/net/softnet_stat"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 { // hex: processed, dropped, time_squeeze
			d, _ := strconv.ParseUint(f[1], 16, 64)
			q, _ := strconv.ParseUint(f[2], 16, 64)
			s.softnet[0] += d
			s.softnet[1] += q
		}
	}
	for _, l := range strings.Split(k.read("/proc/net/dev"), "\n") {
		name, rest, ok := strings.Cut(l, ":")
		f := strings.Fields(rest)
		if ok && len(f) >= 12 {
			v := uints(f)
			if len(v) >= 12 {
				s.dev[strings.TrimSpace(name)] = [4]uint64{v[0], v[3], v[8], v[11]}
			}
		}
	}
	return s
}

// sample reads the counters once per second for Sample seconds and puts the rates in report.json (R-CLI-41). With 0 it takes one reading and no rates.
func (k *collector) sample() {
	n := k.opt.Sample
	first := k.snap()
	var series []map[string]float64
	prev := first
	for i := 0; i < n; i++ {
		Sleep(timeSecond)
		cur := k.snap()
		series = append(series, busy(prev, cur))
		prev = cur
	}
	k.rep.Numbers["sample_seconds"] = n
	if n == 0 {
		return
	}
	k.rep.Numbers["cpu_busy_percent_per_second"] = series // per CPU, per second: the timing history
	last := prev
	k.rep.Numbers["cpu_busy_percent_average"] = busy(first, last)
	irq := map[string]float64{}
	for name, v := range last.irq {
		if d := v - first.irq[name]; v >= first.irq[name] && d > 0 {
			irq[name] = float64(d) / float64(n)
		}
	}
	k.rep.Numbers["interrupts_per_second"] = irq
	k.rep.Numbers["softnet_dropped"] = last.softnet[0] - first.softnet[0]
	k.rep.Numbers["softnet_time_squeeze"] = last.softnet[1] - first.softnet[1]
	dev := map[string]map[string]float64{}
	for name, v := range last.dev {
		o := first.dev[name]
		if v[0] < o[0] || v[2] < o[2] {
			continue
		}
		dev[name] = map[string]float64{"rx_bytes_per_second": float64(v[0]-o[0]) / float64(n), "tx_bytes_per_second": float64(v[2]-o[2]) / float64(n),
			"rx_drops": float64(v[1] - o[1]), "tx_drops": float64(v[3] - o[3])}
	}
	k.rep.Numbers["devices"] = dev
}

// busy is the share of non-idle time per CPU between two readings, in percent.
func busy(a, b snapshot) map[string]float64 {
	out := map[string]float64{}
	for name, bv := range b.cpu {
		av, ok := a.cpu[name]
		if !ok || len(av) != len(bv) || len(bv) < 4 {
			continue
		}
		var total, idle uint64
		for i := range bv {
			if bv[i] < av[i] {
				total = 0
				break
			}
			total += bv[i] - av[i]
		}
		idle = (bv[3] - av[3])
		if len(bv) > 4 {
			idle += bv[4] - av[4]
		}
		if total > 0 {
			out[name] = float64(int((1-float64(idle)/float64(total))*1000+0.5)) / 10
		}
	}
	return out
}
