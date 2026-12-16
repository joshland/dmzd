// SPDX-License-Identifier: GPL-2.0-only

// Package distro is the distribution table of R-APPLY-3 (Q-FED-1): the supported families, how each is recognised from /etc/os-release, its package
// manager (R-APPLY-43), the names of its packages, and the few paths and units where a family differs from Arch. Everything the rest of dmzd knows
// about a distribution is here; the plan itself names packages the Arch way, so the plan and its goldens do not depend on the family.
package distro

import (
	"os"
	"regexp"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Family is one supported distribution family.
type Family struct {
	ID       string // the ID of /etc/os-release that selects it
	Name     string // the name in `dmzctl host check`
	OSFamily string // the value of apply.Options.OSFamily
	PM       PackageManager

	// Packages maps a package name of the plan (the Arch name) to this family's names; a name not in the map is the same name.
	Packages map[string][]string

	// Networkd is the package that holds systemd-networkd where it is not part of systemd; empty where it is (Arch). The takeover installs it
	// (Q-FED-4) and `host check` says FIX while the unit is missing.
	Networkd string
	// NetworkdSockets are the units besides systemd-networkd.service and systemd-networkd.socket that start networkd again when they are alone left
	// (Fedora 45 has three more); the rollback stops and disables them with the service. Empty on Arch, whose rollback script stays as it was.
	NetworkdSockets []string

	KeaControlDir string // the directory the Kea build accepts for its control socket (kea-dhcp4 -t refuses any other)
	DnsdistConf   string // the file dnsdist.service reads
	// StrongswanDir is where the strongSwan package keeps its configuration: swanctl/ and strongswan.d/ are in it (R-IPSEC-5). Arch: /etc; Fedora: /etc/strongswan.
	StrongswanDir string
	// DnsForwardOnly: the DNS path is dnsdist forwarding to the configured upstream servers and no Knot Resolver (R-DNS-31, Q-FED-3). Set where the
	// distribution has no Knot Resolver 6; the knot renderer, its package, its unit and its validator are then absent from the plan.
	DnsForwardOnly bool
}

// PackageManager is how a family asks which packages are missing and installs them. Argv builders only: the engine runs them through its runner.
type PackageManager struct {
	Name string // pacman, dnf
	// QueryLabel and InstallLabel name the two commands in an error message ("pacman -T failed: ...").
	QueryLabel, InstallLabel string
	// MissingArgv is the query for names; ParseMissing reads its output, one package name per missing package. QueryOK says whether a query worked from
	// its exit code and stderr (a query that lists missing packages may exit non-zero).
	MissingArgv  func(names []string) []string
	ParseMissing func(stdout string) []string
	QueryOK      func(code int, stderr string) bool
	InstallArgv  func(names []string) []string
	// Hint is the command line of an install, for a message to the administrator.
	Hint func(names []string) string
}

// Arch is the first family and the default: a model with no distribution renders and applies as Arch.
var Arch = &Family{
	ID: "arch", Name: "Arch Linux", OSFamily: "Archlinux",
	PM: PackageManager{
		Name:         "pacman",
		QueryLabel:   "pacman -T",
		InstallLabel: "pacman -S",
		MissingArgv:  func(n []string) []string { return append([]string{"pacman", "-T"}, n...) },
		ParseMissing: lines,
		QueryOK:      func(code int, _ string) bool { return code == 0 || code == 127 }, // pacman -T exits 127 when something is missing
		InstallArgv:  func(n []string) []string { return append([]string{"pacman", "-S", "--needed", "--noconfirm"}, n...) },
		Hint:         func(n []string) string { return "pacman -S " + strings.Join(n, " ") },
	},
	KeaControlDir: "/run/kea",
	DnsdistConf:   "/etc/dnsdist.conf",
	StrongswanDir: "/etc",
}

// Fedora is Fedora Linux (Q-FED-1; checked on Fedora 45, FEDORA-PLAN section 9).
var Fedora = &Family{
	ID: "fedora", Name: "Fedora Linux", OSFamily: "Fedora",
	PM: PackageManager{
		Name:         "dnf",
		QueryLabel:   "rpm -q",
		InstallLabel: "dnf install",
		// rpm -q prints "package X is not installed" for each missing name and exits 1 when any is
		MissingArgv: func(n []string) []string { return append([]string{"rpm", "-q"}, n...) },
		ParseMissing: func(out string) []string {
			var missing []string
			for _, l := range lines(out) {
				if v, ok := strings.CutPrefix(l, "package "); ok {
					if name, ok := strings.CutSuffix(v, " is not installed"); ok {
						missing = append(missing, name)
					}
				}
			}
			return missing
		},
		// rpm -q exits with the number of names it did not find, so any code is a result; a query that broke says so on stderr
		QueryOK:     func(code int, stderr string) bool { return code == 0 || strings.TrimSpace(stderr) == "" },
		InstallArgv: func(n []string) []string { return append([]string{"dnf", "-y", "install"}, n...) },
		Hint:        func(n []string) string { return "dnf install " + strings.Join(n, " ") },
	},
	Packages: map[string][]string{
		"iproute2":    {"iproute"},
		"python-yaml": {"python3-pyyaml"},
		"kea":         {"kea", "kea-hooks"}, // libdhcp_lease_cmds.so and libdhcp_run_script.so are in kea-hooks
	},
	Networkd:        "systemd-networkd",
	NetworkdSockets: []string{"systemd-networkd-varlink.socket", "systemd-networkd-varlink-metrics.socket", "systemd-networkd-resolve-hook.socket"},
	KeaControlDir:   "/var/run/kea", // Fedora's Kea build refuses /run/kea
	DnsdistConf:     "/etc/dnsdist/dnsdist.conf",
	StrongswanDir:   "/etc/strongswan",
	DnsForwardOnly:  true, // Fedora 43 and 45 ship Knot Resolver 5.x (kresd@N), not 6: Q-FED-3, decided 2026-12-02
}

var families = []*Family{Arch, Fedora}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Detect reads the text of an os-release file. Arch is ID=arch or an ID_LIKE that names arch (its derivatives); Fedora is ID=fedora only (the
// Red Hat clones have other package names and repositories). Nil: not a supported family.
func Detect(osRelease string) *Family {
	for _, l := range strings.Split(osRelease, "\n") {
		if v, ok := strings.CutPrefix(l, "ID="); ok {
			for _, f := range families {
				if strings.Trim(v, `"`) == f.ID {
					return f
				}
			}
		}
	}
	for _, l := range strings.Split(osRelease, "\n") {
		if v, ok := strings.CutPrefix(l, "ID_LIKE="); ok && strings.Contains(v, "arch") {
			return Arch
		}
	}
	return nil
}

// FromRoot detects the family of the host whose files rp maps (a nil rp is the real root). Nil when the file cannot be read or the family is unsupported.
func FromRoot(rp func(string) string) *Family {
	p := "/etc/os-release"
	if rp != nil {
		p = rp(p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return Detect(string(b))
}

// ByOSFamily returns the family whose apply.Options.OSFamily is name; nil for any other.
func ByOSFamily(name string) *Family {
	for _, f := range families {
		if f.OSFamily == name {
			return f
		}
	}
	return nil
}

// Of returns the family with the ID; Arch for an empty or unknown one (the default of every model).
func Of(id string) *Family {
	for _, f := range families {
		if f.ID == id {
			return f
		}
	}
	return Arch
}

// Names maps the names of the plan to this family's, in order, without repeats.
func (f *Family) Names(planNames []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range planNames {
		m, ok := f.Packages[n]
		if !ok {
			m = []string{n}
		}
		for _, x := range m {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	return out
}

// Attach records the host's family in a resolved model, as the HA overlay records the pin: the renderers read it for the values where a family
// differs (the Kea control socket directory, the dnsdist file). An unreadable or unsupported host leaves the default, Arch. rp maps an absolute path.
func Attach(m *model.Model, rp func(string) string) {
	if m == nil {
		return
	}
	if f := FromRoot(rp); f != nil {
		m.Distro = f.ID
	}
	m.LocalZone = LocalZone(rp)
}

var zoneName = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)

// LocalZone is the zone the box's clock is set to (R-TIME-17, Q-TIME-2; owner, 2026-12-15: "dmzd uses it"): the name after "zoneinfo/" in the
// target of the /etc/localtime link, else the first line of Debian's /etc/timezone; "" when neither names a zone Go's time package loads. dmzd
// never writes /etc/localtime.
func LocalZone(rp func(string) string) string {
	var name string
	if t, err := os.Readlink(rp("/etc/localtime")); err == nil {
		if _, after, ok := strings.Cut(t, "zoneinfo/"); ok {
			name = after
		}
	}
	if name == "" {
		if b, err := os.ReadFile(rp("/etc/timezone")); err == nil {
			name, _, _ = strings.Cut(strings.TrimSpace(string(b)), "\n")
		}
	}
	if !zoneName.MatchString(name) || name == "Local" {
		return ""
	}
	if _, err := time.LoadLocation(name); err != nil {
		return ""
	}
	return name
}

// KeaSocket is the path of Kea's control socket in the configuration this family's Kea accepts (it is the same socket as paths.KeaSocket: /var/run is a
// link to /run on Fedora, so the readers keep the short path).
// SwanctlDir is the directory of swanctl.conf and its conf.d; StrongswanD the one of the charon drop-ins.
func (f *Family) SwanctlDir() string  { return f.StrongswanDir + "/swanctl" }
func (f *Family) StrongswanD() string { return f.StrongswanDir + "/strongswan.d" }

func (f *Family) KeaSocket() string { return f.KeaControlDir + "/kea4-ctrl-socket" }
