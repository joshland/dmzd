// SPDX-License-Identifier: GPL-2.0-only

package testutil

import (
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// ReadExample reads a node file of the root examples/ folder (R-CFG-58) joined with the dmzd.yml beside it, as the one document the rest of dmzd works on
// (R-CFG-59): dmzd-he.yml goes with node-he.yml, dmzd.yml with every other node file. A file with no such neighbour is returned as it is.
func ReadExample(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	shared := "dmzd.yml"
	if filepath.Base(path) == "node-he.yml" {
		shared = "dmzd-he.yml"
	}
	s, err := os.ReadFile(filepath.Join(filepath.Dir(path), shared))
	if err != nil {
		return b, nil
	}
	return config.Merge(b, s)
}
