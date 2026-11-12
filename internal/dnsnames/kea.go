// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/kea"
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// KeaSocket reads the local Kea over its control socket (R-CLI-10 client of internal/ctl/dhcp).
type KeaSocket struct{ C *kea.Client }

// NewKeaSocket is the reader of the standard socket.
func NewKeaSocket(root string) *KeaSocket {
	return &KeaSocket{C: &kea.Client{Path: paths.RP(root, paths.KeaSocket), Dial: kea.UnixDialer}}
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
	return parseAssigned(r.Args)
}

// parseAssigned sums the subnets' assigned-addresses from a statistic-get-all answer. Kea returns each statistic as a list of samples, newest first, and a
// sample is [value, "timestamp"]: the timestamp is a string, so the sample is not a list of numbers (the count check never ran on the rig until this was fixed,
// run 148).
func parseAssigned(args json.RawMessage) (int, error) {
	var stats map[string][][]json.RawMessage
	if err := json.Unmarshal(args, &stats); err != nil {
		return 0, fmt.Errorf("statistic-get-all: %v", err)
	}
	total := 0
	for name, v := range stats {
		if assignedRE.MatchString(name) && len(v) > 0 && len(v[0]) > 0 {
			var n json.Number
			if err := json.Unmarshal(v[0][0], &n); err != nil {
				return 0, fmt.Errorf("statistic %s: %v", name, err)
			}
			i, err := n.Int64()
			if err != nil {
				return 0, fmt.Errorf("statistic %s: %v", name, err)
			}
			total += int(i)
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

// pushChunk is how many names go into one console call: the argument of one command stays far below the kernel's 128 KiB limit for a single argument.
const pushChunk = 600

// luaQuote is a Lua string literal for a DNS name or an address (letters, digits, dots and dashes; the escapes are for safety only).
func luaQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// Push implements Pusher (R-DNSN-8): dmzLeasesBegin(), dmzLeasesAdd({...}) per chunk, dmzLeasesCommit() (the Lua is in render/dnsdist_template.go). Only the commit swaps the
// names in, so a failure in between leaves the table that is in force. The commit's answer must say "reloaded".
func (r *DnsdistReloader) Push(ctx context.Context, names []leasezones.Name) error {
	to := r.Timeout
	if to <= 0 {
		to = 5 * time.Second
	}
	run := r.Run
	if run == nil {
		run = func(ctx context.Context, argv ...string) (string, error) {
			out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
			return string(out), err
		}
	}
	call := func(expr string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, to)
		defer cancel()
		out, err := run(cctx, "dnsdist", "-C", r.Client, "-c", "-e", expr)
		if err != nil {
			return out, fmt.Errorf("dnsdist push: %v: %s", err, strings.TrimSpace(out))
		}
		if strings.Contains(out, "error") {
			return out, fmt.Errorf("dnsdist push: %s", strings.TrimSpace(out))
		}
		return out, nil
	}
	if _, err := call("dmzLeasesBegin()"); err != nil {
		return err
	}
	for i := 0; i < len(names); i += pushChunk {
		end := i + pushChunk
		if end > len(names) {
			end = len(names)
		}
		var b strings.Builder
		b.WriteString("dmzLeasesAdd({")
		for _, n := range names[i:end] {
			b.WriteString("[" + luaQuote(n.Name) + "]={a={" + luaQuote(n.IP) + "}},")
		}
		b.WriteString("})")
		if _, err := call(b.String()); err != nil {
			return err
		}
	}
	out, err := call("dmzLeasesCommit()")
	if err != nil {
		return err
	}
	if !strings.Contains(out, "reloaded") {
		return fmt.Errorf("dnsdist push: %s", strings.TrimSpace(out))
	}
	return nil
}

// patchRE reads "N entries live" from the answer of dmzLeasesPatch ("patched: N entries live, M lease names").
var patchRE = regexp.MustCompile(`patched: (\d+) entries live`)

// Patch implements Patcher: dmzLeasesPatch({puts}, {dels}) in one console call. The answer says how many entries dnsdist holds; "error" (no table pushed yet, a
// dnsdist that restarted) is a failure, so the engine falls back to the whole table on the retry.
func (r *DnsdistReloader) Patch(ctx context.Context, puts []leasezones.Name, dels []string) (int, error) {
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
	var b strings.Builder
	b.WriteString("dmzLeasesPatch({")
	for _, n := range puts {
		b.WriteString("[" + luaQuote(n.Name) + "]={a={" + luaQuote(n.IP) + "}},")
	}
	b.WriteString("},{")
	for _, n := range dels {
		b.WriteString(luaQuote(n) + ",")
	}
	b.WriteString("})")
	out, err := run(ctx, "dnsdist", "-C", r.Client, "-c", "-e", b.String())
	if err != nil {
		return 0, fmt.Errorf("dnsdist patch: %v: %s", err, strings.TrimSpace(out))
	}
	m := patchRE.FindStringSubmatch(out)
	if m == nil {
		return 0, fmt.Errorf("dnsdist patch: %s", strings.TrimSpace(out))
	}
	n, _ := strconv.Atoi(m[1])
	return n, nil
}
