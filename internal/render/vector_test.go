// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"
)

func TestVector_RLOG15_ConfigShape(t *testing.T) {
	c := VectorConfig{URL: "https://loki.example:3100", CredentialsFile: "/etc/dmz/loki.json", Tenant: "site1", Node: "hosta", HARole: "master", Zone: "lan", Labels: map[string]string{"site": "x762"}}
	got, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"data_dir = \"/var/lib/vector\"\n",
		"[secret.dmz]\ntype = \"file\"\npath = \"/etc/dmz/loki.json\"\n",
		"[sources.journal]\ntype = \"journald\"\n",
		"endpoint = \"https://loki.example:3100\"\n",
		"tenant_id = \"site1\"\n",
		"user = \"SECRET[dmz.user]\"\npassword = \"SECRET[dmz.password]\"\n",
		"[sinks.loki.labels]\nunit = \"{{ unit }}\"\ntag = \"{{ tag }}\"\nha_role = \"master\"\nnode = \"hosta\"\nsite = \"x762\"\nzone = \"lan\"\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	again, _ := c.Render()
	if again != got {
		t.Error("render is not deterministic")
	}
	min, err := VectorConfig{URL: "http://10.0.0.1:3100", Node: "n"}.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, no := range []string{"secret.", "tenant_id", "sinks.loki.auth"} {
		if strings.Contains(min, no) {
			t.Errorf("minimal config has %q", no)
		}
	}
}

func TestVector_RLOG14_UnitsAndLabels(t *testing.T) {
	got, _ := VectorConfig{URL: "http://l:3100", Node: "n"}.Render()
	for _, u := range []string{`starts_with(unit, "dmz")`, `unit == "kea-dhcp4-server.service"`, `starts_with(unit, "kresd@")`, `unit == "dnsdist.service"`,
		`unit == "bird.service"`, `unit == "keepalived.service"`, `starts_with(unit, "wg-quick@")`, `"dmz-drop: "`} {
		if !strings.Contains(got, u) {
			t.Errorf("unit filter lacks %s", u)
		}
	}
	if strings.Contains(got, "sshd") {
		t.Error("an unlisted unit is shipped")
	}
}

// R-HA-56, R-LOG-14 (Q-HA-53). TestVector_RHA56_HALogReadFromTheFileNotTwice: on an HA node Vector reads keepalived's log file itself (a
// journal that stops reading delays nothing shipped from it), its lines go through the same redaction and labels, and the copies dmzd
// forwarded into the journal (DMZ_FORWARDED) are skipped, so Loki gets each line once. A standalone node has no file source.
func TestVector_RHA56_HALogReadFromTheFileNotTwice(t *testing.T) {
	ha, _ := VectorConfig{URL: "http://l:3100", Node: "n", HALog: true}.Render()
	for _, w := range []string{"[sources.halog]\ntype = \"file\"\ninclude = [\"/run/dmz/keepalived.log\"]", "inputs = [\"halog\"]",
		`._SYSTEMD_UNIT = "keepalived.service"`, `inputs = ["select", "halog_fields"]`, "!exists(.DMZ_FORWARDED) && ("} {
		if !strings.Contains(ha, w) {
			t.Errorf("HA config lacks %q:\n%s", w, ha)
		}
	}
	one, _ := VectorConfig{URL: "http://l:3100", Node: "n"}.Render()
	if strings.Contains(one, "[sources.halog]") || !strings.Contains(one, "!exists(.DMZ_FORWARDED)") {
		t.Errorf("standalone config:\n%s", one)
	}
}

func TestVector_RLOG14_RedactsSecrets(t *testing.T) {
	got, _ := VectorConfig{URL: "http://l:3100", Node: "n"}.Render()
	for _, w := range []string{"token|password|passwd|secret|authorization|psk|private[ _]key", "[redacted]", "bearer"} {
		if !strings.Contains(got, w) {
			t.Errorf("redaction step lacks %q", w)
		}
	}
	if strings.Index(got, "[transforms.redact]") > strings.Index(got, "[sinks.loki]") || !strings.Contains(got, `inputs = ["redact"]`) {
		t.Error("the sink does not read the redacted stream")
	}
	if strings.Contains(got, "password = \"") && !strings.Contains(got, "SECRET[") {
		t.Error("a literal password in the config")
	}
}

func TestVector_RLOG16_BufferPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		mb   int
		want string
		err  bool
	}{
		{"memory", 0, "type = \"memory\"\nmax_events = 5000\nwhen_full = \"drop_newest\"", false},
		{"disk", 256, "type = \"disk\"\nmax_size = 268435456\nwhen_full = \"drop_newest\"", false},
		{"too small", 100, "", true},
		{"too big", 5000, "", true},
	} {
		got, err := VectorConfig{URL: "http://l:3100", Node: "n", BufferMB: tc.mb}.Render()
		if (err != nil) != tc.err {
			t.Errorf("%s: err %v", tc.name, err)
			continue
		}
		if !tc.err && !strings.Contains(got, tc.want) {
			t.Errorf("%s: missing %q", tc.name, tc.want)
		}
	}
}

func TestVector_RLOG13_Validate(t *testing.T) {
	ok := VectorConfig{URL: "http://l:3100", Node: "n"}
	for _, tc := range []struct {
		name string
		mut  func(*VectorConfig)
		err  bool
	}{
		{"ok", func(*VectorConfig) {}, false},
		{"scheme", func(c *VectorConfig) { c.URL = "ftp://x" }, true},
		{"quote in url", func(c *VectorConfig) { c.URL = "http://x\"y" }, true},
		{"relative creds", func(c *VectorConfig) { c.CredentialsFile = "loki.json" }, true},
		{"tenant", func(c *VectorConfig) { c.Tenant = "a b" }, true},
		{"reserved label", func(c *VectorConfig) { c.Labels = map[string]string{"unit": "x"} }, true},
		{"bad label key", func(c *VectorConfig) { c.Labels = map[string]string{"Site": "x"} }, true},
		{"bad label value", func(c *VectorConfig) { c.Labels = map[string]string{"site": "a\"b"} }, true},
		{"bad node", func(c *VectorConfig) { c.Node = "a\nb" }, true},
	} {
		c := ok
		tc.mut(&c)
		if err := c.Validate(); (err != nil) != tc.err {
			t.Errorf("%s: err %v", tc.name, err)
		}
	}
}

// The example in contrib/observability/vector is the renderer's output for this key, so it cannot drift (R-LOG-15). VECTOR_UPDATE=1 rewrites it.
func TestVector_RLOG15_ContribExampleIsRendered(t *testing.T) {
	got, err := VectorConfig{URL: "https://loki.example.net:3100", CredentialsFile: "/etc/dmz/loki-credentials.json", Tenant: "site1", Node: "hosta", HARole: "master", Zone: "lan", HALog: true}.Render()
	if err != nil {
		t.Fatal(err)
	}
	const path = "../../contrib/observability/vector/dmz.example.toml"
	if os.Getenv("VECTOR_UPDATE") == "1" {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s differs from the renderer's output; run VECTOR_UPDATE=1 go test ./internal/render -run ContribExample", path)
	}
}
