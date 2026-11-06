// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/dhcp"
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// KeaSocket reads the local Kea over its control socket (R-CLI-10 client of internal/ctl/dhcp).
type KeaSocket struct{ C *dhcp.Client }

// NewKeaSocket is the reader of the standard socket.
func NewKeaSocket() *KeaSocket {
	return &KeaSocket{C: &dhcp.Client{Path: paths.RP(paths.KeaSocket), Dial: dhcp.UnixDialer}}
}

// Leases is lease4-get-all.
func (k *KeaSocket) Leases(context.Context) ([]leasezones.Lease, error) {
	ls, err := k.C.Leases()
	if err != nil {
		return nil, err
	}
	out := make([]leasezones.Lease, len(ls))
	for i, l := range ls {
		out[i] = leasezones.Lease{IP: l.IP, MAC: l.MAC, Hostname: l.Hostname, CLTT: l.CLTT, ValidLft: l.ValidLft, State: l.State}
	}
	return out, nil
}

var assignedRE = regexp.MustCompile(`^subnet\[\d+\]\.assigned-addresses$`)

// Assigned is the sum of the subnets' assigned-addresses statistics (statistic-get-all).
func (k *KeaSocket) Assigned(context.Context) (int, error) {
	r, err := k.C.Command("statistic-get-all", nil)
	if err != nil {
		return 0, err
	}
	var stats map[string][][]json.Number
	if err := json.Unmarshal(r.Args, &stats); err != nil {
		return 0, fmt.Errorf("statistic-get-all: %v", err)
	}
	total := 0
	for name, v := range stats {
		if assignedRE.MatchString(name) && len(v) > 0 && len(v[0]) > 0 {
			n, err := v[0][0].Int64()
			if err != nil {
				return 0, fmt.Errorf("statistic %s: %v", name, err)
			}
			total += int(n)
		}
	}
	return total, nil
}

// HAState is the local server's HA state from status-get ("" without the HA hook).
func (k *KeaSocket) HAState(context.Context) (string, error) {
	r, err := k.C.Command("status-get", nil)
	if err != nil {
		return "", err
	}
	var st struct {
		HA []struct {
			Servers struct {
				Local struct {
					State string `json:"state"`
				} `json:"local"`
			} `json:"ha-servers"`
		} `json:"high-availability"`
	}
	if err := json.Unmarshal(r.Args, &st); err != nil || len(st.HA) == 0 {
		return "", nil
	}
	return st.HA[0].Servers.Local.State, nil
}

// DnsdistReloader runs `dnsdist -C /etc/dmz/dns-client.lua -c -e 'dmzReload()'` (LEASED-SPEC 5.2): a line containing "reloaded" is success, anything
// else (an error line, a non-zero exit, a timeout of 5 s) is a failed reload and the old table stays in force in dnsdist.
type DnsdistReloader struct {
	Client  string
	Timeout time.Duration
	// Run is the command runner; tests replace it.
	Run func(ctx context.Context, argv ...string) (string, error)
}

// Reload implements Reloader.
func (r *DnsdistReloader) Reload(ctx context.Context) error {
	to := r.Timeout
	if to <= 0 {
		to = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	run := r.Run
	if run == nil {
		run = func(ctx context.Context, argv ...string) (string, error) {
			out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
			return string(out), err
		}
	}
	out, err := run(ctx, "dnsdist", "-C", r.Client, "-c", "-e", "dmzReload()")
	if err != nil {
		return fmt.Errorf("dnsdist reload: %v: %s", err, strings.TrimSpace(out))
	}
	if !strings.Contains(out, "reloaded") {
		return fmt.Errorf("dnsdist reload: %s", strings.TrimSpace(out))
	}
	return nil
}
