// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
)

// TestMigrations_RMIG28_TheAPIListsAndApplies (issue #16): GET /v1/config/migrations lists the pending steps with the schema now and the newest;
// POST /v1/config/migrations/apply runs the automatic ones (the same steps as the CLI) and answers what ran and what is left; applying it needs the
// admin scope.
func TestMigrations_RMIG28_TheAPIListsAndApplies(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	mp := filepath.Join(dir, "dmzd.yml")
	_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte(s3Node), 0o640)
	_ = os.WriteFile(mp, []byte(s3Main), 0o640)
	h := api.Handler(&api.Service{ConfigPath: mp, Root: root, Migrations: ForDaemon(root)})
	call := func(method, path string) api.MigrationsJSON {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		var out api.MigrationsJSON
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return out
	}
	st := call("GET", api.MigrationsPath)
	if st.Schema != 2 || st.Latest != 3 || len(st.Pending) != 1 || st.Pending[0].ID != "schema-3" || !st.Pending[0].Automatic {
		t.Fatalf("pending: %+v", st)
	}
	st = call("POST", api.MigrationsApplyPath)
	if st.Error != "" || len(st.Done) != 1 || st.Done[0].ID != "schema-3" || len(st.Pending) != 0 || st.Schema != 3 || !strings.Contains(st.Output, "schema_version 3") {
		t.Fatalf("apply: %+v", st)
	}
	if b, _ := os.ReadFile(mp); !strings.Contains(string(b), "ha_shared:") {
		t.Errorf("dmzd.yml after the apply:\n%s", b)
	}
	if st := call("GET", api.MigrationsPath); len(st.Pending) != 0 {
		t.Errorf("nothing left: %+v", st)
	}
	if got := api.NeedScope("POST", api.MigrationsApplyPath); got != "admin" {
		t.Errorf("the apply needs admin, got %s", got)
	}
	if got := api.NeedScope("GET", api.MigrationsPath); got != "read" {
		t.Errorf("the list needs read, got %s", got)
	}
}
