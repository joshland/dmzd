// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The schema version of a document is decided in one place (A-5, R-VAL-436). Every check that is a schema 2 feature asks isV2; none reads
// `schema_version` itself, so "which schema is this document" cannot drift between the sections. A schema 1 document is the base schema; the schema 2
// keys in it are refused with `needs schema_version: 2` by the section check that owns the key (the texts are golden_errors content).

// schemaVersionOK reports whether schema_version is absent (schema 1) or an integer from 1 to config.SchemaLatest (R-CFG-68, Q-CFG-19: the running
// serial of the configuration's layout). schemaVersionText is the error for any other value: a newer number than this dmzd reads says so; 0, a string,
// a float, a boolean or null is `must be 1, 2 or 3` (reported once, by checkAdmin).
func schemaVersionOK(cfg dict) bool {
	sv, has := cfg.Get("schema_version")
	if !has {
		return true
	}
	n, ok := sv.(int64)
	return ok && n >= 1 && n <= config.SchemaLatest
}

func schemaVersionText(cfg dict) string {
	sv, _ := cfg.Get("schema_version")
	if n, ok := sv.(int64); ok && n > config.SchemaLatest {
		return fmt.Sprintf("%d is the schema of a newer dmzd; this one reads up to %d: upgrade dmzd (R-CFG-68)", n, config.SchemaLatest)
	}
	return fmt.Sprintf("must be 1, 2 or %d", config.SchemaLatest)
}

// isV2 reports whether the document has the schema 2 features: schema_version is the integer 2 or a later schema this dmzd reads (R-CFG-68: every
// schema from 2 on is schema 2 with a newer layout of the two files). A document with an invalid schema_version is not schema 2.
func isV2(cfg dict) bool {
	sv, _ := cfg.Get("schema_version")
	n, ok := sv.(int64)
	return ok && n >= 2 && n <= config.SchemaLatest
}
