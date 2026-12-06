// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// TestProvisionToken_RSEC48_OwnFileAndLocalRoot: the provisioning listener's handler takes only the tokens of its own file, and a request it accepts is
// root on the box (R-CFG-60); a token of the main file is unknown there, and the main listener's chain does not mark local root.
func TestProvisionToken_RSEC48_OwnFileAndLocalRoot(t *testing.T) {
	dir := t.TempDir()
	prov := &Tokens{Path: filepath.Join(dir, "provision-tokens.json")}
	main := &Tokens{Path: filepath.Join(dir, "api-tokens.json")}
	webbs, _, err := prov.Create("provision-webbs", "apply")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := main.Create("terraform", "apply")
	if err != nil {
		t.Fatal(err)
	}
	var root bool
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { root = LocalRoot(r.Context()) })
	provH := RequireToken(prov, AsLocalRoot(probe))
	mainH := RequireToken(main, probe)
	for _, tc := range []struct {
		name     string
		h        http.Handler
		secret   string
		code     int
		wantRoot bool
	}{
		{"the webbs token on the provisioning listener", provH, webbs, http.StatusOK, true},
		{"a main token on the provisioning listener", provH, other, http.StatusUnauthorized, false},
		{"the webbs token on the main listener", mainH, webbs, http.StatusUnauthorized, false},
		{"a main token on the main listener", mainH, other, http.StatusOK, false},
	} {
		root = false
		req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+tc.secret)
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, req)
		if rec.Code != tc.code || root != tc.wantRoot {
			t.Errorf("%s: %d root=%v, want %d root=%v", tc.name, rec.Code, root, tc.code, tc.wantRoot)
		}
	}
}
