// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func missingUnit(r Result) bool {
	s := r.Stderr + r.Stdout
	return strings.Contains(s, "not found") || strings.Contains(s, "No such file") || strings.Contains(s, "not-found") ||
		strings.Contains(s, "does not exist") || strings.Contains(s, "Could not find") || strings.Contains(s, "not loaded")
}

func (e *Engine) unitEnabled(ctx context.Context, name string) (enabled, exists bool) {
	r := e.run(ctx, "systemctl", "is-enabled", name)
	out := strings.TrimSpace(r.Stdout)
	switch out {
	case "enabled", "enabled-runtime", "static", "alias", "indirect", "generated":
		return true, true
	case "disabled", "masked", "masked-runtime":
		return false, true
	}
	if missingUnit(r) || out == "" && r.Code != 0 {
		return false, false
	}
	return r.OK(), true
}

// planInstallsUnit: the plan writes the unit's file, or for an instance (`dmz-vpn@ipsec.service`) its template (`dmz-vpn@.service`): report-125, the
// first apply with a VPN namespace through the daemon was refused on a node that had never had the template.
func (e *Engine) planInstallsUnit(name string) bool {
	names := []string{name}
	if at := strings.IndexByte(name, '@'); at > 0 {
		if dot := strings.LastIndexByte(name, '.'); dot > at+1 {
			names = append(names, name[:at+1]+name[dot:])
		}
	}
	for _, n := range names {
		if e.in.Plan.File("/etc/systemd/system/"+n) != nil || e.in.Plan.File("/usr/lib/systemd/system/"+n) != nil {
			return true
		}
	}
	return false
}

func (e *Engine) unitActive(ctx context.Context, name string) bool {
	return strings.TrimSpace(e.run(ctx, "systemctl", "is-active", name).Stdout) == "active"
}

// convergeUnit enables and starts a unit (R-APPLY-32): a running unit is not restarted.
func (e *Engine) convergeUnit(ctx context.Context, name string, enabled bool, state string) error {
	return e.convergeServices(ctx, []plan.Service{{Name: name, Enabled: enabled, State: strp(state)}})
}

// enableOnly enables a unit and never starts it (R-APPLY-33).
func (e *Engine) enableOnly(ctx context.Context, name string) error {
	return e.convergeServices(ctx, []plan.Service{{Name: name, Enabled: true}})
}

// convergeServices is R-APPLY-32: in plan order, enable or disable, then start or stop; null state leaves the run state alone.
func (e *Engine) convergeServices(ctx context.Context, svcs []plan.Service) error {
	if !e.services() {
		return nil
	}
	var failed []string
	for _, s := range svcs {
		if err := e.convergeOne(ctx, s); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", s.Name, err))
			e.say("%s: %v", s.Name, err)
		}
	}
	if len(failed) > 0 {
		e.diagnose(ctx)
		// the services and their errors are in the error itself: through the daemon the engine's output is not the client's (V9, 2026-11-22)
		return fail("a service did not start: %s", strings.Join(failed, "; "))
	}
	return nil
}

func (e *Engine) convergeOne(ctx context.Context, s plan.Service) error {
	enabled, exists := e.unitEnabled(ctx, s.Name)
	e.fact("unit-enabled:"+s.Name, fmt.Sprintf("%v %v", enabled, exists))
	if !exists {
		if !s.Enabled {
			return nil // disabling a unit that does not exist is not an error
		}
		// R-APPLY-45: in check mode the plan's own unit files are not installed yet, so a unit the apply brings (dmz-dnsnames.service with
		// dns.register_leases) is missing now and would be there; it is reported as a change, not refused (local KVM test V9, 2026-11-22: every first
		// apply with lease names failed through the daemon, whose apply starts with this check)
		// R-APPLY-49, report-89: the same for a unit that a package brings. When the apply would install packages (check mode records them at step 3) the
		// absent unit is one of the changes, not a failure: the daemon's plan is this check run, and a refusal here meant that no feature whose package is
		// missing could be applied through the daemon. With nothing to install the unit is really missing.
		if e.Opt.Check && (e.planInstallsUnit(s.Name) || e.Opt.ManagePackages && len(e.report.Packages) > 0) {
			e.report.Services = append(e.report.Services, ServiceChange{s.Name, "enable"})
			e.report.change("would enable %s (installed by this apply)", s.Name)
			if s.State != nil && *s.State == "started" {
				e.report.Services = append(e.report.Services, ServiceChange{s.Name, "start"})
				e.report.change("would start %s", s.Name)
			}
			return nil
		}
		return errf("Could not find the requested service %s", s.Name)
	}
	if enabled != s.Enabled {
		verb := "disable"
		if s.Enabled {
			verb = "enable"
		}
		e.report.Services = append(e.report.Services, ServiceChange{s.Name, verb})
		if e.Opt.Check {
			e.report.change("would %s %s", verb, s.Name)
		} else {
			if r := e.run(ctx, "systemctl", verb, s.Name); !r.OK() {
				if !s.Enabled && missingUnit(r) {
					return nil
				}
				return errf("systemctl %s %s: %s", verb, s.Name, strings.TrimSpace(r.Stderr))
			}
			e.report.change("%sd %s", verb, s.Name)
		}
	}
	if s.State == nil {
		return nil
	}
	active := e.unitActive(ctx, s.Name)
	e.fact("unit-active:"+s.Name, fmt.Sprint(active))
	switch {
	case *s.State == "started" && !active:
		e.report.Services = append(e.report.Services, ServiceChange{s.Name, "start"})
		if e.Opt.Check {
			e.report.change("would start %s", s.Name)
			return nil
		}
		if r := e.run(ctx, "systemctl", "start", s.Name); !r.OK() {
			if s.Name == "vector.service" { // R-LOG-16: shipping only adds; a Vector that does not start is a warning here too (report-133)
				e.say("warning: vector.service did not start (logs are not shipped; the box is applied): %s; see journalctl -u vector.service", strings.TrimSpace(r.Stderr+r.Stdout))
				return nil
			}
			if s.Name == "dmz-publish.service" || s.Name == "dmz-publish.socket" { // R-FW-49
				e.say("warning: %s did not start (published names are not served; the rest is applied): %s; see journalctl -u %s", s.Name, strings.TrimSpace(r.Stderr+r.Stdout), s.Name)
				return nil
			}
			return errf("systemctl start %s: %s", s.Name, strings.TrimSpace(r.Stderr))
		}
		e.report.change("started %s", s.Name)
	case *s.State == "stopped" && active:
		e.report.Services = append(e.report.Services, ServiceChange{s.Name, "stop"})
		if e.Opt.Check {
			e.report.change("would stop %s", s.Name)
			return nil
		}
		if r := e.run(ctx, "systemctl", "stop", s.Name); !r.OK() {
			return errf("systemctl stop %s: %s", s.Name, strings.TrimSpace(r.Stderr))
		}
		e.report.change("stopped %s", s.Name)
	}
	return nil
}
