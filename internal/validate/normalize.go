// SPDX-License-Identifier: GPL-2.0-only

package validate

// The schema version of a document is decided in one place (A-5, R-VAL-436). Every check that is a schema 2 feature asks isV2; none reads
// `schema_version` itself, so "which schema is this document" cannot drift between the sections. A schema 1 document is the base schema; the schema 2
// keys in it are refused with `needs schema_version: 2` by the section check that owns the key (the texts are golden_errors content).

// schemaVersionOK reports whether schema_version is absent (schema 1) or the integer 1 or 2. Any other value (0, 3, a string, a float, a boolean, null)
// is `schema_version: must be 1 or 2` (reported once, by checkAdmin).
func schemaVersionOK(cfg dict) bool {
	sv, has := cfg.Get("schema_version")
	if !has {
		return true
	}
	n, ok := sv.(int64)
	return ok && (n == 1 || n == 2)
}

// isV2 reports whether the document is schema 2: schema_version is the integer 2. A document with an invalid schema_version is not schema 2.
func isV2(cfg dict) bool {
	sv, _ := cfg.Get("schema_version")
	n, ok := sv.(int64)
	return ok && n == 2
}
