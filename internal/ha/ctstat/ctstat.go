// SPDX-License-Identifier: GPL-2.0-only

// Package ctstat reads conntrackd's counts (`conntrackd -s`) and compares the two nodes of a pair: whether the standby holds the active node's flows
// (R-HA-27, R-HA-36; report-81).
package ctstat

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Stats is what `conntrackd -s` says about the two caches: the internal cache holds this node's own flows, the external cache holds the peer's flows
// replicated to this node (R-HA-27).
type Stats struct {
	Internal, External, Failed int
	// Kernel is the size of this node's kernel conntrack table (nf_conntrack_count), 0 when it was not read. Without an external cache (Q-HA-47 1B,
	// DisableExternalCache) the peer's entries go straight into the kernel table and conntrackd counts them in neither cache.
	Kernel int
}

// Held is how many of the peer's flows this node holds (R-HA-36): the external cache when there is one (a pair from before Q-HA-47), else the kernel
// table less this node's own flows.
func (s Stats) Held() int {
	if s.External > 0 || s.Kernel <= s.Internal {
		return s.External
	}
	return s.Kernel - s.Internal
}

// KernelCountFile is where the kernel's conntrack table size is read.
const KernelCountFile = "/proc/sys/net/netfilter/nf_conntrack_count"

// ReadKernel reads KernelCountFile under root (tests pass a directory); 0 when it cannot be read.
func ReadKernel(root string) int {
	b, err := os.ReadFile(filepath.Join(root, KernelCountFile))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// Parse reads the sections of `conntrackd -s`. A number it does not find stays 0.
func Parse(out string) Stats {
	var st Stats
	section := ""
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "cache internal"):
			section = "internal"
		case strings.HasPrefix(l, "cache external"):
			section = "external"
		case strings.HasPrefix(l, "current active connections"):
			n := lastInt(l)
			if section == "external" {
				st.External = n
			} else {
				st.Internal = n
			}
		}
		if i := strings.Index(l, "failed:"); i >= 0 && section != "" {
			st.Failed += lastInt(l[i:])
		}
	}
	return st
}

func lastInt(s string) int {
	f := strings.Fields(strings.NewReplacer(":", " ", "\t", " ").Replace(s))
	for i := len(f) - 1; i >= 0; i-- {
		if n, err := strconv.Atoi(f[i]); err == nil {
			return n
		}
	}
	return 0
}

// The R-HA-36 threshold. Below MinActive flows on the active node the counts are not compared: a small table moves by tens of flows between two
// readings taken a moment apart. Above it the standby must hold at least MinPercent of the active node's flows. A healthy pair holds nearly all of them
// (short flows come and go on both sides within the sync's own delay), a standby whose conntrackd started without a resync holds only the flows that
// changed since (report-81: 146 of about 700), so half is far from both and does not flap.
const (
	MinActive  = 100
	MinPercent = 50
)

// Short reports whether the standby's external cache holds too few of the active node's flows (R-HA-36), and the reason to print when it does.
func Short(standbyExternal, activeInternal int) (bool, string) {
	if activeInternal < MinActive || standbyExternal*100 >= activeInternal*MinPercent {
		return false, ""
	}
	return true, fmt.Sprintf("the standby holds %d of the active node's %d flows (under %d%%): idle flows would be lost at a failover", standbyExternal, activeInternal, MinPercent)
}

// Fix is what to run when Short says so: the role step on the standby (R-HA-35), or the resync request itself on a standby whose release has no
// `ha resync` (a rolling upgrade).
const Fix = "on the standby run `sudo dmzctl ha resync` (a release without it: `sudo conntrackd -C /etc/conntrackd/conntrackd.conf -n`)"
