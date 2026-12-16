// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func postText(t *testing.T, h http.Handler, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// R-API-34, Q-WEB-18: with node.yml and dmzd.yml the Advanced tab gets both files byte for byte; a dmzd.yml text joined with node.yml on disk is the whole
// document (the node's keys and the text's own lines, its comments kept), and a node key in the text is refused (422). With one file the page gets that file
// and the join is the text itself. Both are scope read.
func TestConfigFiles_RAPI34_SplitAndOneFile(t *testing.T) {
	s, _ := newService(t)
	dir := t.TempDir()
	node, _ := os.ReadFile("../../examples/home/node.yml")
	shared, _ := os.ReadFile("../../examples/home/dmzd.yml")
	if err := os.WriteFile(filepath.Join(dir, "node.yml"), node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dmzd.yml"), shared, 0o640); err != nil {
		t.Fatal(err)
	}
	s.ConfigPath = filepath.Join(dir, "dmzd.yml")
	h := Handler(s)

	_, files := call(t, h, "GET", ConfigFilesPath, "")
	edited := strings.Replace(string(shared), "lan_to_wan: allow", "lan_to_wan: allow # an operator's note", 1) // a heading comment is lost: report-140
	code, joined := postText(t, h, ConfigJoinPath, edited)
	doc, _ := joined["document"].(string)
	badCode, bad := postText(t, h, ConfigJoinPath, "hostname: other\n"+string(shared))

	one, _ := newService(t)
	oneFile, _ := os.ReadFile(one.ConfigPath)
	_, oneFiles := call(t, Handler(one), "GET", ConfigFilesPath, "")
	_, oneJoin := postText(t, Handler(one), ConfigJoinPath, "anything: kept\n")

	tests := []struct {
		name string
		ok   bool
	}{
		{"split: dmzd.yml as it is", files["split"] == true && files["shared"] == string(shared) && files["shared_path"] == s.ConfigPath},
		{"split: node.yml as it is", files["node"] == string(node) && files["node_path"] == filepath.Join(dir, "node.yml")},
		{"join: the node's keys", code == 200 && strings.Contains(doc, "hostname: homefw") && strings.Contains(doc, "192.168.10.1/24")},
		{"join: the text's comment", strings.Contains(edited, "an operator's note") && strings.Contains(doc, "# an operator's note")},
		{"join: a node key in the text is refused", badCode == 422 && strings.Contains(bad["error"].(string), "hostname")},
		{"one file: that file", oneFiles["split"] == false && oneFiles["shared"] == string(oneFile) && oneFiles["node"] == nil},
		{"one file: the join is the text", oneJoin["document"] == "anything: kept\n"},
		{"scope read", needScope("GET", ConfigFilesPath) == "read" && needScope("POST", ConfigJoinPath) == "read"},
	}
	for _, tc := range tests {
		if !tc.ok {
			t.Errorf("%s\nfiles %v\njoined %d %v\nbad %d %v", tc.name, files["split"], code, joined["error"], badCode, bad)
		}
	}
}
