// SPDX-License-Identifier: GPL-2.0-only

package validate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

const refDir = "../../reference"

// schemaJSON converts a loaded document to the values a JSON document holds. It refuses what JSON cannot say (a non-string key, a timestamp).
func schemaJSON(v any) (any, error) {
	switch v := v.(type) {
	case nil, bool, string, float64:
		return v, nil
	case int64:
		return json.Number(strconv.FormatInt(v, 10)), nil
	case *big.Int:
		return json.Number(v.String()), nil
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			j, err := schemaJSON(x)
			if err != nil {
				return nil, err
			}
			out[i] = j
		}
		return out, nil
	case *config.Map:
		out := make(map[string]any, v.Len())
		for _, k := range v.Keys() {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("non-string key %#v", k)
			}
			x, _ := v.Get(k)
			j, err := schemaJSON(x)
			if err != nil {
				return nil, err
			}
			out[ks] = j
		}
		return out, nil
	}
	return nil, fmt.Errorf("%T has no JSON form", v)
}

func compileRefSchema(t testing.TB) *jsonschema.Schema {
	t.Helper()
	s, err := jsonschema.NewCompiler().Compile(filepath.Join(refDir, "gateway.schema.json"))
	if err != nil {
		t.Fatalf("compile gateway.schema.json: %v", err)
	}
	return s
}

// Why the reference schema accepts a document the validator refuses (R-CFG-49). Every golden_errors case is refused by validate; where the schema also
// refuses it the two agree and nothing is listed. Where the schema accepts it, the case is listed in schemaAllow with the reason, so that a new
// disagreement (a case added, or a rule moved) fails until someone has looked at it.
const (
	// The rule compares two fields, or a field with the computed state of the document: JSON Schema 2020-12 has no way to say it.
	reasonCross = "cross-field rule: needs values from two places (or a computed address set) at once"
	// The schema types the value as a string and has no pattern for it; the validator parses it as an address, a prefix or a range (R-VAL-5) and the
	// parse is Python ipaddress, not a regular expression.
	reasonParse = "value-format rule: the validator parses an address or prefix; the schema only says string"
	// The rule depends on a sibling key's value (mode, kind, shared); if/then could say it but the reference schema does not encode the condition.
	reasonCond = "conditional rule: required or allowed by the value of a sibling key; the reference schema does not encode the condition"
	// The rule refuses a v1 document using a feature the owner moved to schema 2; the reference schema describes schema 1 only.
	reasonSchema = "schema-version rule: a v1 document using a feature the owner moved to schema 2"
)

var schemaAllow = map[string]string{
	"cross-ha-ipv6-parse":   reasonParse,
	"cross-ha-ipv6-tunnel":  reasonCross,
	"cross-ha-ipv6-tunnel2": reasonCross,
	"cross-ha-ipv6":         reasonCond,
	"cross-ipv6-overlap":    reasonCross,
	"cross-members":         reasonCross,
	"cross-names-macs":      reasonCross,
	"cross-subnets":         reasonCross,
	"dhcp-range-contains":   reasonCross,
	"dhcp-range-outside":    reasonCross,
	"fw-forwards-dhcp":      reasonCross,
	"fw-forwards-ha":        reasonCross,
	"ha-bird":               reasonCond,
	"ha-parse":              reasonParse,
	"ha-v2-no-sync-key":     reasonCond, // Q-HA-27: required in every schema 2 HA pair; the reference schema does not encode the schema-version condition
	"ha-same":               reasonCross,
	"ha-schema1":            reasonSchema,
	"lan-address-parse":     reasonParse,
	"lan-ipv6-d":            reasonParse,
	"links-bond-ok-options": reasonCond,
	"links-cycle":           reasonCross,
	"misc-flowtable-ha":     reasonCross,
	"multi-ha":              reasonCross,
	"multi-link-zones":      reasonCross,
	"sec-ha":                reasonParse,
	"sw-conflicts":          reasonCond,
	"sw-links":              reasonCross,
	"sw-mode":               reasonCond,
	"sw-underlay2":          reasonCross,
	"sw-underlay4":          reasonCross,
	"vpn-policy-ha":         reasonCross,
	"wan-address-parse":     reasonParse,
	"wan-dhcp-servers":      reasonParse,
	"wan6-static-missing":   reasonCond,
	"wan6-static-parse":     reasonParse,
	"wan6-tunnel-same":      reasonCross,
}

// schemaPaths are the instance locations of the leaf errors of a schema failure, written the way the validator writes paths (a.b[0].c).
func schemaPaths(err error) []string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return []string{""}
	}
	var out []string
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			out = append(out, dotted(e.InstanceLocation))
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	return out
}

func dotted(loc []string) string {
	var b strings.Builder
	for _, p := range loc {
		if _, err := strconv.Atoi(p); err == nil {
			b.WriteString("[" + p + "]")
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(p)
	}
	return b.String()
}

var errPath = regexp.MustCompile(`^([A-Za-z0-9_.\[\]-]+): `)

// validatorPaths are the paths in front of the ": " of each validator error ("" for an error without one).
func validatorPaths(errs []string) []string {
	var out []string
	for _, e := range errs {
		if m := errPath.FindStringSubmatch(e); m != nil {
			out = append(out, m[1])
		} else {
			out = append(out, "")
		}
	}
	return out
}

var bracket = regexp.MustCompile(`\[[^\]]*\]`)

// related: the same location, or one inside the other (an unknown key is reported by the validator at the key and by the schema at its object). A list
// entry is [<index>] for the schema and, for a named entry such as a tunnel or a peer, [<name>] for the validator, so both compare as [].
func related(a, b string) bool {
	a, b = bracket.ReplaceAllString(a, "[]"), bracket.ReplaceAllString(b, "[]")
	if a == b || a == "" || b == "" {
		return true
	}
	return strings.HasPrefix(a, b+".") || strings.HasPrefix(a, b+"[") || strings.HasPrefix(b, a+".") || strings.HasPrefix(b, a+"[")
}

// TestGoldenErrorsSchema_RCFG49 runs every golden_errors case through reference/gateway.schema.json as well as the validator (A-5). The two shall agree
// where the schema can express the rule: a refusal by both at a related location, or a case listed in schemaAllow with the reason the schema cannot say
// it. A case the validator accepts must pass the schema. A listed case the schema now refuses is stale and fails, so the list cannot rot.
func TestGoldenErrorsSchema_RCFG49(t *testing.T) {
	s := compileRefSchema(t)
	files, _ := filepath.Glob(filepath.Join(refDir, "golden_errors", "*.yml"))
	if len(files) == 0 {
		t.Fatal("no golden_errors cases")
	}
	seen := map[string]bool{}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".yml")
		seen[name] = true
		t.Run(name, func(t *testing.T) {
			_, listed := schemaAllow[name]
			doc, err := config.Load(f)
			if err != nil {
				// A document the loader refuses (R-CFG-48 aliases, R-CFG-47 budget) never reaches the validator or the schema.
				if listed {
					t.Errorf("listed in schemaAllow but the loader refuses it: %v", err)
				}
				return
			}
			verrs := validate.Validate(doc)
			var serr error
			if j, jerr := schemaJSON(doc); jerr != nil {
				serr = jerr // JSON cannot say it (a non-string key): the schema side refuses it
			} else {
				serr = s.Validate(j)
			}
			switch {
			case len(verrs) == 0 && serr != nil:
				t.Errorf("validate accepts, the schema refuses: %v", serr)
			case len(verrs) == 0 && listed:
				t.Errorf("listed in schemaAllow but validate accepts it")
			case len(verrs) == 0:
			case serr == nil && !listed:
				t.Errorf("validate refuses (%s) and the schema accepts, and the case is not in schemaAllow: add it with the reason, or fix the schema", verrs[0])
			case serr == nil:
			case listed:
				t.Errorf("listed in schemaAllow (%s) but the schema now refuses it: remove the entry", schemaAllow[name])
			default:
				vp, sp := validatorPaths(verrs), schemaPaths(serr)
				for _, a := range vp {
					for _, b := range sp {
						if related(a, b) {
							return
						}
					}
				}
				t.Errorf("both refuse but at different places: validate %q, schema %q", vp, sp)
			}
		})
	}
	var stale []string
	for n := range schemaAllow {
		if !seen[n] {
			stale = append(stale, n)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("schemaAllow names cases that do not exist: %v", stale)
	}
}

// hasNull reports whether the value holds a null anywhere: the schema is stricter than the reader there (R-CFG-46, R-CFG-3), a known and documented
// disagreement, so the differential does not compare such documents.
func hasNull(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case []any:
		for _, x := range v {
			if hasNull(x) {
				return true
			}
		}
	case *config.Map:
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			if hasNull(x) {
				return true
			}
		}
	}
	return false
}

// inRefScope reports whether the differential covers the document: schema 1 (schema_version absent or 1), no null, and top-level keys all known to the
// reference schema (the schema 2 keys live in internal/config/schema_v2.json, R-CFG-49).
func inRefScope(doc any, top map[string]bool) bool {
	m, ok := doc.(*config.Map)
	if !ok || hasNull(doc) {
		return false
	}
	for _, k := range m.Keys() {
		ks, ok := k.(string)
		if !ok || !top[ks] {
			return false
		}
	}
	if sv, has := m.Get("schema_version"); has && sv != int64(1) {
		return false
	}
	return true
}

func refTopKeys(t testing.TB) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(refDir, "gateway.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	top := map[string]bool{}
	for k := range s.Properties {
		top[k] = true
	}
	return top
}

// FuzzValidateImpliesSchema_RCFG51: a schema 1 document that validate accepts shall pass reference/gateway.schema.json (A-5; the converse does not
// hold, R-CFG-49). `go test -fuzz FuzzValidateImpliesSchema_RCFG51 ./internal/validate -fuzztime 1m`; the plain `go test` runs the seeds, which are
// every example and every golden_errors case. A failure is a validator laxer than the schema (a defect in dmzd, or a schema too strict), or a
// construct to add to the documented scope.
func FuzzValidateImpliesSchema_RCFG51(f *testing.F) {
	for _, g := range []string{"examples/*.yml", "examples/rig/*.yml", "golden_errors/*.yml"} {
		files, _ := filepath.Glob(filepath.Join(refDir, g))
		for _, p := range files {
			if b, err := os.ReadFile(p); err == nil {
				f.Add(b)
			}
		}
	}
	s := compileRefSchema(f)
	top := refTopKeys(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<18 {
			t.Skip()
		}
		doc, err := config.Parse(b)
		if err != nil || !inRefScope(doc, top) {
			return
		}
		if errs := validate.Validate(doc); len(errs) > 0 {
			return
		}
		j, err := schemaJSON(doc)
		if err != nil {
			t.Fatalf("validate accepts a document JSON cannot say: %v", err)
		}
		if err := s.Validate(j); err != nil {
			t.Fatalf("validate accepts, the schema refuses: %v", err)
		}
	})
}
