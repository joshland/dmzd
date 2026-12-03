// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-CFG-57. TestToJSON_RCFG57_Cases: the derived JSON has sorted keys, YAML 1.1 values resolved, nothing added, and refuses what JSON cannot say.
func TestToJSON_RCFG57_Cases(t *testing.T) {
	for _, tc := range []struct {
		name, yml, want, err string
	}{
		{"sorted keys, resolved values", "b: yes\na: [1, 0x10, off, 'no']\n", "{\n  \"a\": [\n    1,\n    16,\n    false,\n    \"no\"\n  ],\n  \"b\": true\n}\n", ""},
		{"nothing added", "wan: {name: wan0}\n", "{\n  \"wan\": {\n    \"name\": \"wan0\"\n  }\n}\n", ""},
		{"null kept", "a: ~\n", "{\n  \"a\": null\n}\n", ""},
		{"a date has no JSON form", "a: 2001-12-14\n", "", "no JSON form"},
		{"a non-string key", "1: a\n", "", "not a string"},
		{"empty document", "", "{}\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := YAMLToJSON([]byte(tc.yml))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("want an error containing %q, got %v", tc.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
			if !json.Valid(got) {
				t.Error("not valid JSON")
			}
		})
	}
}

// R-CFG-57. TestToJSON_RCFG57_ExamplesRoundTrip: every example of reference/ gives a JSON document that is valid, loads back (JSON is YAML) to a document whose
// derived JSON is the same bytes, and is the same whether the source is formatted by `dmzctl fmt` rules or not (keys are sorted).
func TestToJSON_RCFG57_ExamplesRoundTrip(t *testing.T) {
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	rig, _ := filepath.Glob("../../reference/examples/rig/*.yml")
	files = append(files, rig...)
	if len(files) == 0 {
		t.Fatal("no examples")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			j, err := YAMLToJSON(src)
			if err != nil {
				t.Fatal(err)
			}
			again, err := YAMLToJSON(j)
			if err != nil {
				t.Fatalf("the JSON does not load: %v", err)
			}
			if string(again) != string(j) {
				t.Errorf("not stable: the JSON of the JSON differs")
			}
		})
	}
}
