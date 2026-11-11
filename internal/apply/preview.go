// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// ChangePlan is the structured diff of desired against observed state (R-APPLY-50): every action the apply would take, with the effects
// in plain words, and the content address of R-APPLY-51 (Q-APPLY-5).
type ChangePlan struct {
	Files    []FileChange    `json:"files"`
	Handlers []string        `json:"handlers"`
	Services []ServiceChange `json:"services"`
	Drops    []LinkDrop      `json:"drops"`
	Blocked  []string        `json:"blocked"`
	Packages []string        `json:"packages"`
	Removed  []string        `json:"removed"`
	Effects  []string        `json:"effects"`
	Impact   string          `json:"impact"` // the worst impact class of any action: none, control-plane, flows, role (R-APPLY-57)
	// Error is a failure the apply would hit before changing anything (a missing HA secret, a blocked link deletion, a network manager
	// that is active). The plan is still returned so that the client can show it.
	Error string `json:"error,omitempty"`

	Hash  string            `json:"hash"`
	Parts Parts             `json:"parts"`
	Facts map[string]string `json:"facts"` // the observed facts the hash covers, by key
}

// Parts are the three inputs of the hash, each as a digest, so that a refusal can say which one changed (Q-APPLY-5).
type Parts struct {
	Document string `json:"document"` // the normalised configuration document
	Rendered string `json:"rendered"` // the rendered plan and the dmzd version
	Observed string `json:"observed"` // the observed facts the diff read
}

func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s\n", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// renderedDigest covers every file (content, mode, owner, group, notifications, validate), service, package and owned glob of the plan, and
// the dmzd version. Secrets are not in the plan; a file with the HA secret placeholder is covered with the placeholder.
func renderedDigest(in Input, version string) string {
	var b strings.Builder
	b.WriteString(version + "\n")
	b.WriteString(in.Plan.JSON())
	files := append([]*plan.File{}, in.Plan.Files...)
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for _, f := range files {
		sum := sha256.Sum256([]byte(f.Content))
		fmt.Fprintf(&b, "%s %x\n", f.Path, sum)
	}
	fmt.Fprintf(&b, "%v\n", in.Extras)
	return digest(b.String())
}

func observedDigest(facts map[string]string) string {
	keys := make([]string, 0, len(facts))
	for k := range facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, facts[k])
	}
	return digest(b.String())
}

// Preview computes the change plan: the apply run in check mode (nothing changes, no validate command runs), plus the hash.
// docDigest is the digest of the normalised configuration document (the caller normalises it); version is the dmzd version.
func Preview(ctx context.Context, opt Options, fsys FS, run Runner, in Input, docDigest, version string) *ChangePlan {
	opt.Check = true
	e := New(opt, fsys, run, in, nil)
	rep, err := e.Apply(ctx)
	cp := &ChangePlan{
		Files: rep.Files, Handlers: rep.Handlers, Services: rep.Services, Drops: rep.Drops, Blocked: rep.Blocked,
		Packages: rep.Packages, Removed: rep.Removed, Facts: rep.facts,
	}
	if cp.Facts == nil {
		cp.Facts = map[string]string{}
	}
	if err != nil {
		cp.Error = err.Error()
		// the failure is itself part of the observed state
		cp.Facts["error"] = err.Error()
	}
	cp.Effects = effects(cp, in.Plan)
	cp.Impact = planImpact(cp)
	cp.Parts = Parts{Document: docDigest, Rendered: renderedDigest(in, version), Observed: observedDigest(cp.Facts)}
	cp.Hash = digest(cp.Parts.Document, cp.Parts.Rendered, cp.Parts.Observed)
	return cp
}

// Empty reports a plan with nothing to do.
func (c *ChangePlan) Empty() bool {
	return len(c.Files) == 0 && len(c.Handlers) == 0 && len(c.Services) == 0 && len(c.Drops) == 0 && len(c.Packages) == 0 && len(c.Removed) == 0
}

// Why explains how two plans differ, for the refusal of a stale plan (R-APPLY-51): the document, the version or rendering, or which
// observed facts changed.
func (c *ChangePlan) Why(old *ChangePlan) string {
	var out []string
	if c.Parts.Document != old.Parts.Document {
		out = append(out, "the configuration document changed")
	}
	if c.Parts.Rendered != old.Parts.Rendered {
		out = append(out, "the rendered plan or the dmzd version changed")
	}
	if c.Parts.Observed != old.Parts.Observed {
		var keys []string
		seen := map[string]bool{}
		for k, v := range c.Facts {
			if old.Facts[k] != v {
				keys = append(keys, k)
			}
			seen[k] = true
		}
		for k := range old.Facts {
			if !seen[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) > 8 {
			keys = append(keys[:8], fmt.Sprintf("and %d more", len(keys)-8))
		}
		out = append(out, "the host changed: "+strings.Join(keys, ", "))
	}
	if len(out) == 0 {
		return "the plan is unchanged"
	}
	return strings.Join(out, "; ")
}

// effects states what the actions mean, in plain words (R-APPLY-50).
func effects(c *ChangePlan, p *plan.Plan) []string {
	var out []string
	add := func(s string) { out = append(out, s) }
	has := func(h string) bool {
		for _, x := range c.Handlers {
			if x == h {
				return true
			}
		}
		return false
	}
	touched := func(prefix string) bool {
		for _, f := range c.Files {
			if strings.HasPrefix(f.Path, prefix) {
				return true
			}
		}
		return false
	}
	for _, b := range c.Blocked {
		add("WOULD CUT your management session: " + b + " would be deleted")
	}
	if len(c.Blocked) == 0 && c.Error != "" {
		add("the apply would fail: " + strings.SplitN(c.Error, "\n", 2)[0])
	}
	for _, d := range c.Drops {
		add("virtual link " + d.Name + " is deleted and created again (" + d.Why + "): traffic over it is interrupted")
	}
	if has("reload networkd") {
		add("systemd-networkd reloads: addresses, routes or links may change, and sessions over them may be cut")
	}
	if has("reload nftables") || touched("/etc/dmz/nftables") {
		add("the firewall ruleset is replaced atomically: rules that open or close ports take effect at once")
	}
	if has("restart kea") {
		add("the DHCP server restarts: clients keep their leases")
	}
	if has("restart dnsdist") || has("restart knot-resolver") {
		add("the DNS resolver restarts: queries fail for a moment")
	}
	if has("reload dnsdist") {
		add("DNS overrides reload without a restart")
	}
	if has("restart keepalived") || has("reload keepalived") {
		add("keepalived restarts or reloads: the VRRP role may be re-elected")
	}
	if has("reload vpn namespaces") {
		add("WireGuard namespaces reload: tunnels are re-established")
	}
	if has("reload sysctl") {
		add("kernel settings change")
	}
	for _, s := range c.Services {
		add("unit " + s.Name + ": " + s.Action)
	}
	if len(c.Removed) > 0 {
		add(fmt.Sprintf("%d file(s) the formula owned are removed", len(c.Removed)))
	}
	if len(c.Packages) > 0 {
		add("packages are installed: " + strings.Join(c.Packages, " "))
	}
	if c.Empty() && c.Error == "" {
		add("nothing changes")
	}
	_ = p
	return out
}
