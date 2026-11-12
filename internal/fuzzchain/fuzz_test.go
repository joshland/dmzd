// SPDX-License-Identifier: GPL-2.0-only

// Package fuzzchain holds the Go fuzz targets of the input path (A-4b): a document through parse, validate, resolve and render, and the lease env of the peer.
// `go test -fuzz FuzzChain ./internal/fuzzchain -fuzztime 1m`; the seed corpus is every example and every golden_errors case, and the plain `go test` runs the seeds.
package fuzzchain

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func seeds(f *testing.F) {
	for _, g := range []string{"../../reference/examples/*.yml", "../../reference/golden_errors/*.yml"} {
		files, _ := filepath.Glob(g)
		for _, p := range files {
			if b, err := os.ReadFile(p); err == nil {
				f.Add(b)
			}
		}
	}
}

// FuzzChain: no input may panic the parser, the validator, the resolver or the renderer; a document the validator accepts must resolve and render.
func FuzzChain(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		doc, err := config.Parse(b)
		if err != nil {
			return
		}
		if errs := validate.Validate(doc); len(errs) > 0 {
			return
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Fatalf("validate accepted a document that does not resolve: %v", err)
		}
		_ = render.Render(m)
	})
}

// FuzzLeaseEnv: the peer's lease env is parsed without a panic, and what is accepted is a typed record (S-1).
func FuzzLeaseEnv(f *testing.F) {
	f.Add("LEASE_IP=192.0.2.5\nLEASE_PREFIX=24\nLEASE_ROUTER=192.0.2.1\nLEASE_TIME=3600\nLEASE_OBTAINED=1\n")
	f.Add("LEASE_IP=$(id)\n")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ha.ParseLeaseEnv(s) })
}
