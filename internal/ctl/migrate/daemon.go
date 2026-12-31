// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"context"
	"os"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// ForDaemon is the schema steps for the daemon's API (R-MIG-28: GET /v1/config/migrations, POST /v1/config/migrations/apply), below root
// ($DMZ_ROOT). The apply runs the same steps as `dmzctl migrate upgrade`, with their output collected.
func ForDaemon(root string) api.Migrations { return daemonSteps{root: root} }

type daemonSteps struct{ root string }

func toAPI(s Step) api.MigrationStep { return api.MigrationStep(s) }

func (d daemonSteps) Pending(path string) ([]api.MigrationStep, error) {
	steps, err := Pending(path)
	if err != nil {
		return nil, err
	}
	out := make([]api.MigrationStep, 0, len(steps))
	for _, s := range steps {
		out = append(out, toAPI(s))
	}
	return out, nil
}

func (d daemonSteps) Apply(path string) ([]api.MigrationStep, *api.MigrationStep, string, error) {
	var buf bytes.Buffer
	c := &cli.Ctx{Prog: "dmzd", Stdout: &buf, Stderr: &buf, Stdin: strings.NewReader(""), Ctx: context.Background(), Now: time.Now,
		Env: func(k string) string {
			switch k {
			case "DMZ_ROOT":
				return d.root
			case "DMZ_CONFIG":
				return path
			}
			return os.Getenv(k)
		}}
	done, stop, err := Apply(c, path)
	out := make([]api.MigrationStep, 0, len(done))
	for _, s := range done {
		out = append(out, toAPI(s))
	}
	var st *api.MigrationStep
	if stop != nil {
		x := toAPI(*stop)
		st = &x
	}
	return out, st, buf.String(), err
}
