// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// R-WEB-16 (Q-MIG-3, planned): the migrator keeps compiling for the browser, so webbs can run it on the admin's machine and the file never leaves.
// The test builds cmd/dmzd-migrate-wasm for js/wasm; running it needs a JavaScript engine, which the rig or the owner's browser provides.
func TestMigrate_RWEB16_BuildsForTheBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-build: skipped with -short")
	}
	out := filepath.Join(t.TempDir(), "migrate.wasm")
	cmd := exec.Command("go", "build", "-o", out, "../../../cmd/dmzd-migrate-wasm")
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build for js/wasm: %v\n%s", err, b)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() < 1<<20 {
		t.Fatalf("no wasm produced: %v", err)
	}
}
