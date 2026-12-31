// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"errors"
	"net/http"
)

// The configuration's schema migrations over the API (R-MIG-28, Q-CFG-19; issue #16: the page lists them and applies the automatic ones). The steps
// themselves are dmzctl's (internal/ctl/migrate), which this package cannot import; the daemon hands them in as Service.Migrations.

// MigrationsPath lists the pending steps (read scope); MigrationsApplyPath runs the automatic ones (admin scope: they rewrite node.yml too).
const (
	MigrationsPath      = "/v1/config/migrations"
	MigrationsApplyPath = "/v1/config/migrations/apply"
)

// MigrationStep is one step, as `dmzctl migrate upgrade --check` lists it.
type MigrationStep struct {
	ID          string `json:"id"`
	What        string `json:"what"`
	Automatic   bool   `json:"automatic"`
	Requirement string `json:"requirement"`
	Command     string `json:"command,omitempty"`
}

// Migrations is what the daemon gives the API: the pending steps of the configuration at path, and a run of the automatic ones (done in order;
// stop is the manual step that ended the run, if one did; out is what the steps printed).
type Migrations interface {
	Pending(path string) ([]MigrationStep, error)
	Apply(path string) (done []MigrationStep, stop *MigrationStep, out string, err error)
}

// MigrationsJSON is the answer of both routes.
type MigrationsJSON struct {
	Schema  int64           `json:"schema_version"`    // the configuration's schema now
	Latest  int64           `json:"schema_latest"`     // the newest this dmzd reads
	Pending []MigrationStep `json:"pending"`           // still to do, in order; empty when none
	Done    []MigrationStep `json:"done,omitempty"`    // the apply: what ran
	Stopped *MigrationStep  `json:"stopped,omitempty"` // the apply: the manual step that ended it
	Output  string          `json:"output,omitempty"`  // the apply: what the steps said
	Error   string          `json:"error,omitempty"`   // the apply: a step that failed (nothing of it was changed)
}

var errNoMigrations = errors.New("this daemon has no migrations (dmzctl migrate upgrade does them)")

func (s *Service) migrationsState() (MigrationsJSON, error) {
	if s.Migrations == nil {
		return MigrationsJSON{}, errNoMigrations
	}
	p, err := s.Migrations.Pending(s.configPath())
	if err != nil {
		return MigrationsJSON{}, err
	}
	if p == nil {
		p = []MigrationStep{}
	}
	return MigrationsJSON{Schema: s.schemaVersion(), Latest: schemaLatest, Pending: p}, nil
}

func migrationRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), fail func(http.ResponseWriter, error)) {
	mux.HandleFunc("GET "+MigrationsPath, func(w http.ResponseWriter, r *http.Request) {
		st, err := s.migrationsState()
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, st)
	})
	mux.HandleFunc("POST "+MigrationsApplyPath, func(w http.ResponseWriter, r *http.Request) {
		if s.Migrations == nil {
			fail(w, errNoMigrations)
			return
		}
		done, stop, out, aerr := s.Migrations.Apply(s.configPath())
		st, err := s.migrationsState()
		if err != nil {
			fail(w, err)
			return
		}
		st.Done, st.Stopped, st.Output = done, stop, out
		if aerr != nil {
			st.Error = aerr.Error()
		}
		reply(w, 200, st)
	})
}
