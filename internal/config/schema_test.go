// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// toJSON converts a loaded document to the values a JSON document would hold. It refuses what JSON cannot say: a
// non-string key, a timestamp. The schema is stricter than the formula about null and non-string scalars (R-CFG-46).
func toJSON(v any) (any, error) {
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
			j, err := toJSON(x)
			if err != nil {
				return nil, err
			}
			out[i] = j
		}
		return out, nil
	case *Map:
		out := make(map[string]any, v.Len())
		for _, k := range v.Keys() {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("non-string key %#v", k)
			}
			x, _ := v.Get(k)
			j, err := toJSON(x)
			if err != nil {
				return nil, err
			}
			out[ks] = j
		}
		return out, nil
	}
	return nil, fmt.Errorf("%T has no JSON form", v)
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	s, err := c.Compile(filepath.Join(refDir, "gateway.schema.json"))
	if err != nil {
		t.Fatalf("compile gateway.schema.json: %v", err)
	}
	return s
}

const refDir = "../../reference"

// TestExamplesValidate_RCFG46 loads every reference example with the YAML 1.1 loader and validates it against
// reference/gateway.schema.json (JSON Schema 2020-12).
func TestExamplesValidate_RCFG46(t *testing.T) {
	s := compileSchema(t)
	v2, err := jsonschema.NewCompiler().Compile("schema_v2.json") // a document that says schema_version: 2 is checked against dmzd's own v2 schema (Q-CFG-10)
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	var files []string
	for _, g := range []string{"examples/*.yml", "examples/rig/*.yml"} {
		m, _ := filepath.Glob(filepath.Join(refDir, g))
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatal("no reference examples")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			v, err := Load(f)
			if err != nil {
				t.Fatal(err)
			}
			j, err := toJSON(v)
			if err != nil {
				t.Fatal(err)
			}
			schema := s
			if m, ok := j.(map[string]any); ok {
				if fmt.Sprint(m["schema_version"]) == "2" {
					schema = v2
				}
			}
			if err := schema.Validate(j); err != nil {
				t.Errorf("does not validate: %v", err)
			}
		})
	}
}

// TestSchemaRefuses_RCFG46 checks that the harness can fail: an unknown key and a base-60 MAC are refused.
func TestSchemaRefuses_RCFG46(t *testing.T) {
	s := compileSchema(t)
	base := "hostname: fw-a\nwan: {match: {mac: \"aa:bb:cc:dd:ee:01\"}, address: 203.0.113.2/29, gateway: 203.0.113.1}\n" +
		"lan: {match: {mac: \"aa:bb:cc:dd:ee:02\"}, address: 10.10.0.1/24}\n"
	for name, doc := range map[string]string{
		"unknown key":   base + "bogus: 1\n",
		"base-60 mac":   "hostname: fw-a\nwan: {match: {mac: 10:20:30:40:50:59}, address: 203.0.113.2/29, gateway: 203.0.113.1}\nlan: {match: {mac: \"aa:bb:cc:dd:ee:02\"}, address: 10.10.0.1/24}\n",
		"yes as a mode": base + "firewall: {lan_to_wan: yes}\n",
		// R-DNSN-12 (3): dns.deny_names is a list of lower-case single labels.
		"deny_names dotted": base + "dns: {deny_names: [a.b]}\n",
		"deny_names string": base + "dns: {deny_names: printer}\n",
	} {
		t.Run(name, func(t *testing.T) {
			j, err := toJSON(mustParse(t, doc))
			if err != nil {
				t.Fatal(err)
			}
			if s.Validate(j) == nil {
				t.Error("validated, want an error")
			}
		})
	}
}
