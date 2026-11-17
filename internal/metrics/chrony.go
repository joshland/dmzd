// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// chrony exports the time service's state (R-TIME-13, the doctor reads the same): chronyd answering, the clock synchronised to a real source (not "Not synchronised", not the
// orphan fallback 7F7F0101), the stratum, the system offset, the root delay, and how many sources there are and how many answer. Only asked when the config has a time
// section (Source.Chrony).
func (s *Source) chrony(ctx context.Context, add func(string, float64, ...string)) {
	tr := s.Run.Run(ctx, apply.Cmd{Argv: []string{"chronyc", "-c", "tracking"}})
	if !tr.OK() {
		add("dmz_chrony_up", 0)
		return
	}
	add("dmz_chrony_up", 1)
	f := strings.Split(strings.TrimSpace(tr.Stdout), ",")
	if len(f) < 14 {
		return
	}
	sync := f[0] != "00000000" && f[0] != "7F7F0101" && !strings.Contains(f[13], "Not synchronised")
	add("dmz_chrony_synchronised", b2f(sync))
	if st, err := strconv.ParseFloat(f[2], 64); err == nil {
		add("dmz_chrony_stratum", st)
	}
	if off, err := strconv.ParseFloat(f[4], 64); err == nil {
		if off < 0 {
			off = -off
		}
		add("dmz_chrony_offset_seconds", off)
	}
	if rd, err := strconv.ParseFloat(f[10], 64); err == nil {
		add("dmz_chrony_root_delay_seconds", rd)
	}
	src := s.Run.Run(ctx, apply.Cmd{Argv: []string{"chronyc", "-c", "sources"}})
	if !src.OK() {
		return
	}
	total, reach := 0.0, 0.0
	for _, ln := range strings.Split(strings.TrimSpace(src.Stdout), "\n") {
		c := strings.Split(ln, ",")
		if len(c) < 6 {
			continue
		}
		total++
		if r, err := strconv.ParseInt(c[5], 8, 64); err == nil && r != 0 { // the reach register is octal; zero: none of the last 8 polls was answered
			reach++
		}
	}
	add("dmz_chrony_sources", total)
	add("dmz_chrony_sources_reachable", reach)
}
