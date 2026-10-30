// SPDX-License-Identifier: GPL-2.0-only

package api

import _ "embed"

// OpenAPI is the OpenAPI document of the API, the source of truth for the providers and the WebUI.
//
//go:embed openapi.json
var OpenAPI []byte
