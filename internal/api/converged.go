// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// ConvergedTimeout bounds one readiness check (R-API-9): the check is a plan against the host, which runs a few read-only commands; past this the answer is
// "not converged, the check timed out", never a hang.
const ConvergedTimeout = 10 * time.Second

// ConvergedReport is the body of GET /v1/status/converged (R-API-9). Converged is true only when Reasons is empty.
type ConvergedReport struct {
	Converged bool      `json:"converged"`
	Reasons   []string  `json:"reasons"`
	HA        string    `json:"ha,omitempty"` // the VRRP state read (MASTER or BACKUP), when the configuration has HA
	Checked   time.Time `json:"checked"`
}

// Converged answers whether this node has settled on its document (R-API-9): no apply waits for its confirm and the apply state is readable, the plan of the
// document on disk against the host is empty (every file as rendered, no handler, service action, link drop or package left), and, with HA configured, the
// VRRP state is MASTER or BACKUP. It changes nothing and never waits for convergence: the caller polls. It runs at most ConvergedTimeout.
func (s *Service) Converged(ctx context.Context) *ConvergedReport {
	ctx, cancel := context.WithTimeout(ctx, ConvergedTimeout)
	defer cancel()
	r := &ConvergedReport{Reasons: []string{}, Checked: time.Now().UTC()}
	why := func(f string, a ...any) { r.Reasons = append(r.Reasons, fmt.Sprintf(f, a...)) }

	if b := s.Mgr.Blocked(); b != "" {
		why("the apply state is unreadable: %s", b)
	}
	if p := s.Mgr.Status(); p != nil {
		why("an apply (%s) waits for its confirm", p.ID)
	}
	m, merr := s.currentModel()
	if merr != nil {
		why("the configuration cannot be read or does not validate: %v", merr)
	} else {
		cp, err := s.Plan(ctx, nil)
		switch {
		case ctx.Err() != nil:
			why("the check timed out after %s", ConvergedTimeout)
		case err != nil:
			why("the plan failed: %v", err)
		default:
			if cp.Error != "" {
				why("the plan reports an error: %s", strings.SplitN(cp.Error, "\n", 2)[0])
			}
			for _, f := range cp.Files {
				why("file %s differs from the rendered one", f.Path)
			}
			for _, h := range cp.Handlers {
				why("handler pending: %s", h)
			}
			for _, sv := range cp.Services {
				why("unit %s: %s pending", sv.Name, sv.Action)
			}
			for _, d := range cp.Drops {
				why("link %s would be recreated", d.Name)
			}
			if len(cp.Packages) > 0 {
				why("packages missing: %s", strings.Join(cp.Packages, ", "))
			}
			if len(cp.Removed) > 0 {
				why("files to remove: %s", strings.Join(cp.Removed, ", "))
			}
		}
		if m.Ha != nil {
			b, err := os.ReadFile(paths.RP(s.Root, paths.HAStateFile))
			st := strings.TrimSpace(string(b))
			switch {
			case err != nil || st == "":
				why("HA has no state yet (%s is missing)", paths.HAStateFile)
			case st == "MASTER" || st == "BACKUP":
				r.HA = st
			default:
				why("HA is not settled: state %s", st)
			}
		}
	}
	r.Converged = len(r.Reasons) == 0
	return r
}
