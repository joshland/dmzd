// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"embed"
	"io"
	"io/fs"
	"net/http"
)

// The import of an OPNsense export (R-WEB-16, Q-MIG-3): the page script and the migrator compiled to WebAssembly run in the admin's browser,
// so the export never reaches this server. The server only hands out the page, the script and the module; it has no upload endpoint.
//
// assets/migrate.js is committed. assets/migrate.wasm and assets/wasm_exec.js are built by `make webbs-wasm` (the module from
// cmd/dmzd-migrate-wasm, wasm_exec.js from the Go toolchain) and are not in git: a build without them serves a plain "not in this build".
//
//go:embed all:assets
var embeddedAssets embed.FS

// assetFS is the embedded directory; a test replaces it with a directory that holds a freshly built module.
var assetFS fs.FS = embeddedAssets

// assetTypes is the media type of each asset; a WebAssembly module must be application/wasm for streaming instantiation.
var assetTypes = map[string]string{
	"migrate.js":   "text/javascript; charset=utf-8",
	"macs.js":      "text/javascript; charset=utf-8",
	"form.js":      "text/javascript; charset=utf-8",
	"wasm_exec.js": "text/javascript; charset=utf-8",
	"migrate.wasm": "application/wasm",
}

func (s *Server) importRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /import", s.guard(s.gated(StepImport, s.getImport))) // R-WEB-46: after the device
	mux.HandleFunc("GET /import/nics", s.guard(s.getImportNICs))
	mux.HandleFunc("GET /assets/{name}", s.guard(s.getAsset))
}

func (s *Server) getImport(w http.ResponseWriter, r *http.Request) {
	_, err := fs.ReadFile(assetFS, "assets/migrate.wasm")
	s.render(w, "import", map[string]any{"HasModule": err == nil, "Expect": s.expect(StepImport)})
}

func (s *Server) getAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ct, ok := assetTypes[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	f, err := assetFS.Open("assets/" + name)
	if err != nil {
		http.Error(w, "this build of dmzd-webbs has no browser migrator", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ct)
	_, _ = io.Copy(w, f)
}
