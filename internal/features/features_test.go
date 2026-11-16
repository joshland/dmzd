// SPDX-License-Identifier: GPL-2.0-only

package features

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func load(t *testing.T, name string) *model.Model {
	t.Helper()
	m, err := ctlnet.LoadModelAt(filepath.Join("..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func state(r *Report, id string) State {
	for _, it := range r.Features {
		if it.ID == id {
			return it.State
		}
	}
	return "missing"
}

// R-AI-7: ids are unique, every feature has a weight, and a high or medium feature has a suggestion.
func TestFeatures_RAI7_Catalogue(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range table {
		if seen[f.ID] {
			t.Errorf("duplicate id %s", f.ID)
		}
		seen[f.ID] = true
		if f.Title == "" || f.Used == nil || len(f.Keys) == 0 {
			t.Errorf("%s: incomplete", f.ID)
		}
		switch f.Weight {
		case High, Medium:
			if f.Suggest == "" {
				t.Errorf("%s: a %s feature needs a suggestion", f.ID, f.Weight)
			}
		case Core:
			if f.Suggest != "" {
				t.Errorf("%s: a core feature has no suggestion", f.ID)
			}
		default:
			t.Errorf("%s: weight %q", f.ID, f.Weight)
		}
	}
}

// R-AI-7: the states follow the document; a core feature is listed and never suggested.
func TestFeatures_RAI7_States(t *testing.T) {
	tests := []struct {
		file string
		want map[string]State
	}{
		{"gateway-standalone.yml", map[string]State{"ha": NotConfigured, "dnat": Configured, "vpn": NotConfigured}},
		{"gateway-ha-vpn.yml", map[string]State{"ha": Configured, "vpn": Configured, "routing": Configured, "vip": Configured}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			r := Analyse(load(t, tc.file))
			for id, w := range tc.want {
				if g := state(r, id); g != w {
					t.Errorf("%s = %s, want %s", id, g, w)
				}
			}
			for _, id := range r.Suggestions {
				for _, it := range r.Features {
					if it.ID == id && it.Weight == Core {
						t.Errorf("core feature %s suggested", id)
					}
				}
			}
		})
	}
}

// R-AI-7, R-TIME-10: a zone set that switched NTP off on purpose is declined, never suggested; with one zone serving it is configured.
func TestFeatures_RAI7_Declined(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	if m.Time == nil {
		t.Skip("the example is not schema 2")
	}
	for _, l := range m.Lans {
		l.NtpOff = true
	}
	r := Analyse(m)
	if g := state(r, "time"); g != Declined {
		t.Errorf("time = %s, want declined", g)
	}
	for _, id := range r.Suggestions {
		if id == "time" {
			t.Error("a declined feature was suggested")
		}
	}
	m.Lans[0].NtpOff = false
	if g := state(Analyse(m), "time"); g != Configured {
		t.Errorf("time with one zone serving = %s, want configured", g)
	}
}

// R-AI-7: a schema 1 document has no time service and is told so; suggestions are high first, then medium, in table order.
func TestFeatures_RAI7_Order(t *testing.T) {
	m := &model.Model{Wan: &model.Wan{}}
	r := Analyse(m)
	if g := state(r, "time"); g != NotConfigured {
		t.Fatalf("time = %s", g)
	}
	rank := map[Weight]int{High: 0, Medium: 1}
	w := map[string]Weight{}
	for _, f := range table {
		w[f.ID] = f.Weight
	}
	last := -1
	for _, id := range r.Suggestions {
		if rank[w[id]] < last {
			t.Errorf("%s (%s) after a lower weight", id, w[id])
		}
		last = rank[w[id]]
	}
	if len(r.Suggestions) == 0 || r.Suggestions[0] != "time" || r.Suggestions[1] != "shaping" {
		t.Errorf("suggestions = %v, want time and shaping first", r.Suggestions)
	}
}

// R-AI-7: the result holds no address, path or secret.
func TestFeatures_RAI7_NoSecret(t *testing.T) {
	for _, name := range []string{"gateway-ha-vpn.yml", "gateway-ha-6in4.yml", "gateway-dns.yml"} {
		b, _ := json.Marshal(Analyse(load(t, name)))
		for _, bad := range []string{"_file", "10.", "192.168.", "BEGIN", "password"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s: result contains %q", name, bad)
			}
		}
	}
}

// R-AI-7: every top-level model section is read by a feature or excluded with a reason.
func TestFeatures_RAI7_CoversTheModel(t *testing.T) {
	covered := map[string]bool{}
	for _, f := range table {
		for _, k := range f.Keys {
			covered[k] = true
		}
	}
	rt := reflect.TypeOf(model.Model{})
	for i := 0; i < rt.NumField(); i++ {
		tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		if !covered[tag] && Excluded[tag] == "" {
			t.Errorf("model section %q is neither in the feature table nor in Excluded", tag)
		}
	}
	for k := range Excluded {
		if covered[k] {
			t.Errorf("%q is both covered and excluded", k)
		}
	}
}
