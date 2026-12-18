// SPDX-License-Identifier: GPL-2.0-only

// Package plan is the result of rendering: the files to install, the services to converge, the packages and the globs of paths the
// formula owns (spec 12, R-APPLY-5 to R-APPLY-9). Nothing here touches the file system or runs commands.
package plan

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// File is one file to install.
type File struct {
	Path       string // absolute install path
	Content    string // always ends with a newline
	Mode       uint32 // permission bits
	Owner      string
	Group      string
	Component  string   // hold, system, network, firewall, dhcp, dns, time, bird, vpn, ha; anything else is "other" (R-APPLY-5)
	Notify     []string // handler names (Handlers) or `vpn:<namespace>`
	Validate   string   // a command with %s for the new content; empty = none
	CreateOnly bool     // R-RTG-8: written only when the file is missing; an existing file is never compared or rewritten (its owner is a runtime writer); its removal stays the apply's (Own)
	KeepLines  bool     // R-CFG-64: the file is shared with the admin: Content is dmzd's part, and the apply keeps the lines of the present file that are not dmzd's (apply.keepHosts)
	Secret     bool     // R-SEC-58: the content holds secret placeholders the apply fills in; in any other file they stay as they are. Not in plan.json
}

// Service is a unit to converge.
type Service struct {
	Name      string // systemd unit
	Component string
	Enabled   bool    // false: disable (and stop when State is "stopped")
	State     *string // "started", "stopped"; nil = leave the run state alone
}

// Plan is what a renderer run produces.
type Plan struct {
	Files         []*File
	Services      []Service
	Packages      []string
	OwnedGlobs    []string // files the apply may delete when they are absent from Files (R-APPLY-41)
	quietOwned    []string // owned like OwnedGlobs but not written to plan.json (report-14: a path only some documents render, which must still be cleaned up)
	VPNNamespaces []string
}

// FileOption sets a field of a File that is not the default (0644 root:root).
type FileOption func(*File)

func Mode(m uint32) FileOption       { return func(f *File) { f.Mode = m } }
func Owner(o, g string) FileOption   { return func(f *File) { f.Owner, f.Group = o, g } }
func Component(c string) FileOption  { return func(f *File) { f.Component = c } }
func Notify(h ...string) FileOption  { return func(f *File) { f.Notify = append(f.Notify, h...) } }
func Validate(cmd string) FileOption { return func(f *File) { f.Validate = cmd } }

// CreateOnly marks a file the apply only seeds (R-RTG-8, Q-RTG-5): present files are left alone, plan.json says "create_only": true.
func CreateOnly() FileOption { return func(f *File) { f.CreateOnly = true } }

// KeepLines marks a file dmzd shares with the admin (R-CFG-64, /etc/hosts): the apply writes the content and keeps the other lines; plan.json says "keep_lines": true.
func KeepLines() FileOption { return func(f *File) { f.KeepLines = true } }

// Secret marks a file whose secret placeholders the apply fills in (R-SEC-58); it must be closed to other users.
func Secret() FileOption { return func(f *File) { f.Secret = true } }

// AddFile appends a file; a newline is added to the content when it lacks one.
func (p *Plan) AddFile(path, content string, opts ...FileOption) *File {
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	f := &File{Path: path, Content: content, Mode: 0o644, Owner: "root", Group: "root", Notify: []string{}}
	for _, o := range opts {
		o(f)
	}
	p.Files = append(p.Files, f)
	return f
}

// AddService appends a service; state nil leaves the run state alone.
func (p *Plan) AddService(name, component string, enabled bool, state string) {
	s := Service{Name: name, Component: component, Enabled: enabled}
	if state != "" {
		s.State = &state
	}
	p.Services = append(p.Services, s)
}

// AddPackage appends packages not yet in the plan, in first-seen order.
func (p *Plan) AddPackage(names ...string) {
	for _, n := range names {
		if !contains(p.Packages, n) {
			p.Packages = append(p.Packages, n)
		}
	}
}

// Own adds globs of paths the formula owns.
func (p *Plan) Own(globs ...string) {
	for _, g := range globs {
		if !contains(p.OwnedGlobs, g) {
			p.OwnedGlobs = append(p.OwnedGlobs, g)
		}
	}
}

// OwnQuiet owns globs like Own, but they are not part of plan.json (the goldens): for a file that only some documents render and that must go when
// the document stops rendering it (report-14).
func (p *Plan) OwnQuiet(globs ...string) {
	for _, g := range globs {
		if !contains(p.quietOwned, g) {
			p.quietOwned = append(p.quietOwned, g)
		}
	}
}

// AllOwned is every glob the apply may clean up: OwnedGlobs and the quiet ones.
func (p *Plan) AllOwned() []string {
	return append(append([]string{}, p.OwnedGlobs...), p.quietOwned...)
}

// File finds a planned file by path.
func (p *Plan) File(path string) *File {
	for _, f := range p.Files {
		if f.Path == path {
			return f
		}
	}
	return nil
}

// Stale lists the existing paths that match an owned glob but are not produced by the plan (R-APPLY-41), sorted.
func (p *Plan) Stale(existing []string) []string {
	keep := map[string]bool{}
	for _, f := range p.Files {
		keep[f.Path] = true
	}
	var out []string
	for _, e := range existing {
		if keep[e] {
			continue
		}
		for _, g := range p.AllOwned() {
			if fnmatch(g, e) {
				out = append(out, e)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Handlers are the handler names a file may notify, and the command each stands for (R-APPLY-6).
var Handlers = map[string]string{
	"daemon-reload":            "systemctl daemon-reload",
	"reload apparmor":          "apparmor_parser -r -W /etc/apparmor.d/usr.sbin.kea-dhcp4 /etc/apparmor.d/usr.sbin.chronyd   (Debian: the profiles whose local file dmzd writes, R-SEC-50)",
	"reload sysctl":            "sysctl -e -p /etc/sysctl.d/90-dmz.conf",
	"reload networkd":          "networkctl reload",
	"reload nftables":          "systemctl reload nftables",
	"restart dmz-nic-tune":     "systemctl restart dmz-nic-tune",
	"apply shaping":            "/usr/lib/dmz/shaping.sh reapply   (the WAN's CAKE qdiscs and IFB device; under HA only the active node shapes)",
	"restart kea":              "systemctl restart kea-dhcp4",
	"restart knot-resolver":    "systemctl restart knot-resolver",
	"restart dnsdist":          "systemctl restart dnsdist",
	"reload dnsdist":           "dnsdist -C /etc/dmz/dns-client.lua -c -e 'dmzReload()'   (restart when the console does not answer)",
	"restart keepalived":       "systemctl restart keepalived",
	"reload keepalived":        "systemctl reload keepalived   (SIGHUP: keeps the VRRP state and runs no notify script; restart when it is not running)",
	"reload dmz-ha-guard":      "systemctl reload dmz-ha-guard   (SIGHUP: the guard reads its settings again and keeps its state; no pivot)",
	"restart dmz-ha-guard":     "systemctl restart dmz-ha-guard   (a restart starts held: the node leaves the active role until the guard releases)",
	"restart dhcpcd-wan":       "dhcpcd -x <wan>; dhcpcd -b <wan>   (only on the node that holds the shared WAN: the new pinned servers act at once, R-SW-46)",
	"restart conntrackd":       "systemctl restart conntrackd",
	"reload bird":              "systemctl reload bird",
	"restart journald@dmz-dns": "systemctl restart systemd-journald@dmz-dns.service",
	"restart strongswan":       "systemctl try-restart strongswan.service   (charon's own settings changed, R-IPSEC-5)",
	"reload swanctl":           "swanctl --load-all --noprompt   (when strongswan runs: the connections and secrets are read again, after the namespaces, R-IPSEC-6)",
	"restart chrony":           "systemctl restart chronyd.service",
	"reload publish":           "systemctl reload dmz-publish.service   (open connections stay; started when it is not running; never fails the apply, R-FW-49)",
	"restart publish":          "make its account, stop dmz-publish.service, restart dmz-publish.socket, start dmz-publish.service   (the ports or the unit changed, R-FW-49)",
	"update ddns":              "systemctl start dmz-ddns-update.service   (the ddns names now, not at the next timer run; never fails the apply, R-DNS-30)",
}

// FileName is the golden file name of an install path: the path without its leading "/", with "/" written as "__".
func FileName(p string) string { return strings.ReplaceAll(strings.Trim(p, "/"), "/", "__") }

// Snapshot is the golden layout of a plan: one entry per file (FileName -> content) and "plan.json" (R-APPLY-9).
func (p *Plan) Snapshot() map[string][]byte {
	out := map[string][]byte{}
	for _, f := range p.Files {
		out[FileName(f.Path)] = []byte(f.Content)
	}
	out["plan.json"] = []byte(p.JSON())
	return out
}

// JSON is plan.json: sorted keys, indent 2, a trailing newline, as Python's json.dumps(meta, indent=2, sort_keys=True) writes it.
// mode is Python's oct(): "0o644". files is keyed by path; services keep plan order; the lists packages, owned_globs, vpn_namespaces
// and each file's notify are sorted.
func (p *Plan) JSON() string {
	var b strings.Builder
	b.WriteString("{\n  \"files\": ")
	paths := make([]string, 0, len(p.Files))
	byPath := map[string]*File{}
	for _, f := range p.Files {
		if _, dup := byPath[f.Path]; !dup {
			paths = append(paths, f.Path)
		}
		byPath[f.Path] = f // a later file of the same path replaces the earlier, as in a Python dict
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		b.WriteString("{}")
	} else {
		b.WriteString("{\n")
		for i, pa := range paths {
			f := byPath[pa]
			fmt.Fprintf(&b, "    %s: {\n", jstr(pa))
			fmt.Fprintf(&b, "      \"component\": %s,\n", jstr(f.Component))
			fmt.Fprintf(&b, "      \"group\": %s,\n", jstr(f.Group))
			if f.KeepLines {
				b.WriteString("      \"keep_lines\": true,\n")
			}
			fmt.Fprintf(&b, "      \"mode\": %s,\n", jstr(fmt.Sprintf("0o%o", f.Mode)))
			b.WriteString("      \"notify\": " + jlist(sorted(f.Notify), 6) + ",\n")
			fmt.Fprintf(&b, "      \"owner\": %s,\n", jstr(f.Owner))
			if f.CreateOnly { // only when set: every other file keeps its bytes
				b.WriteString("      \"create_only\": true,\n")
			}
			if f.Validate == "" {
				b.WriteString("      \"validate\": null\n")
			} else {
				fmt.Fprintf(&b, "      \"validate\": %s\n", jstr(f.Validate))
			}
			b.WriteString("    }")
			if i < len(paths)-1 {
				b.WriteString(",")
			}
			b.WriteString("\n")
		}
		b.WriteString("  }")
	}
	b.WriteString(",\n  \"owned_globs\": " + jlist(sorted(p.OwnedGlobs), 2))
	b.WriteString(",\n  \"packages\": " + jlist(sorted(p.Packages), 2))
	b.WriteString(",\n  \"services\": ")
	if len(p.Services) == 0 {
		b.WriteString("[]")
	} else {
		b.WriteString("[\n")
		for i, s := range p.Services {
			b.WriteString("    {\n")
			fmt.Fprintf(&b, "      \"component\": %s,\n", jstr(s.Component))
			fmt.Fprintf(&b, "      \"enabled\": %t,\n", s.Enabled)
			fmt.Fprintf(&b, "      \"name\": %s,\n", jstr(s.Name))
			if s.State == nil {
				b.WriteString("      \"state\": null\n")
			} else {
				fmt.Fprintf(&b, "      \"state\": %s\n", jstr(*s.State))
			}
			b.WriteString("    }")
			if i < len(p.Services)-1 {
				b.WriteString(",")
			}
			b.WriteString("\n")
		}
		b.WriteString("  ]")
	}
	b.WriteString(",\n  \"vpn_namespaces\": " + jlist(sorted(p.VPNNamespaces), 2))
	b.WriteString("\n}\n")
	return b.String()
}

func sorted(l []string) []string {
	out := append([]string{}, l...)
	sort.Strings(out)
	return out
}

// jlist is a JSON list of strings, one item per line, closing bracket at the given indent.
func jlist(l []string, indent int) string {
	if len(l) == 0 {
		return "[]"
	}
	pad := strings.Repeat(" ", indent)
	var b strings.Builder
	b.WriteString("[\n")
	for i, s := range l {
		b.WriteString(pad + "  " + jstr(s))
		if i < len(l)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString(pad + "]")
	return b.String()
}

// jstr is a JSON string as Python's json.dumps writes it (ensure_ascii).
func jstr(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r <= 0x7f:
			b.WriteRune(r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		}
	}
	b.WriteByte('"')
	return b.String()
}

// fnmatch is Python's fnmatch.fnmatch on POSIX: `*` matches any characters (a "/" too), `?` one, `[seq]` a class.
func fnmatch(pattern, name string) bool {
	var b strings.Builder
	b.WriteString(`\A(?s:`)
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			j := i + 1
			if j < len(pattern) && pattern[j] == '!' {
				j++
			}
			if j < len(pattern) && pattern[j] == ']' {
				j++
			}
			for j < len(pattern) && pattern[j] != ']' {
				j++
			}
			if j >= len(pattern) {
				b.WriteString(`\[`)
				continue
			}
			class := strings.ReplaceAll(pattern[i+1:j], `\`, `\\`)
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + class + "]")
			i = j
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString(`)\z`)
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(name)
}
