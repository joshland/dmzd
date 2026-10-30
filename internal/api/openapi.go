// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"embed"
	"io/fs"
)

// OpenAPI is the OpenAPI document of the API, the source of truth for the providers and the WebUI.
//
//go:embed openapi.json
var OpenAPI []byte

//go:embed ui
var uiFS embed.FS

// UI is the WebUI: one static page that calls the API (PLATFORM-SPEC 2). It holds no secret; its calls carry the user's token.
func UI() fs.FS {
	sub, _ := fs.Sub(uiFS, "ui")
	return sub
}
