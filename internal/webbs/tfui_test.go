// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (f *flow) toReview(t *testing.T) {
	t.Helper()
	f.toWalk(t)
	for _, a := range WalkAreas {
		f.do(http.MethodPost, "/walk/answer", url.Values{"area": {string(a)}, "answer": {"accepted"}}, nil)
	}
	f.do(http.MethodPost, "/walk/finish", url.Values{}, nil)
	if rec := f.do(http.MethodGet, "/review", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("review: %d", rec.Code)
	}
}

// TestTerraform_RWEB62_ButtonWritesThePlanThroughTheRealHandler: the review's button writes the plan folder (files only), the page names the folder, the
// next commands and the token command, and no token or secret value is anywhere.
func TestTerraform_RWEB62_ButtonWritesThePlanThroughTheRealHandler(t *testing.T) {
	f := newEnforced(t)
	dir := filepath.Join(t.TempDir(), "tf")
	f.s.opt.TFDir = dir
	// a request before the review is complete is the gate's page, and writes nothing
	if rec := f.do(http.MethodPost, "/review/terraform", url.Values{}, nil); rec.Code == http.StatusOK {
		t.Fatalf("the gate let the Terraform ending through: %d", rec.Code)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a folder was written before the review")
	}
	f.toReview(t)
	rec := f.do(http.MethodPost, "/review/terraform", url.Values{}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("terraform: %d %s", rec.Code, rec.Body.String())
	}
	tx := text(rec.Body.String())
	for _, want := range []string{dir, "terraform init", "terraform plan", "terraform apply", "dmzd token create terraform apply", "never runs Terraform"} {
		if !strings.Contains(tx, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, rel := range []string{"main.tf", "secrets.tf", "variables.tf", "README.md", "terraform.tfvars.example"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "nodes"))
	if len(ents) != 1 {
		t.Errorf("node files: %d, want 1", len(ents))
	}
	if st, _ := os.Stat(dir); st == nil || st.Mode().Perm() != 0o700 {
		t.Errorf("folder mode: %v", st)
	}
}

func TestTerraform_RWEB62_RefusesUnderRoot(t *testing.T) {
	f := newEnforced(t)
	f.s.opt.TFDir = "/root/tf"
	f.toReview(t)
	rec := f.do(http.MethodPost, "/review/terraform", url.Values{}, nil)
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "/root") {
		t.Errorf("under /root: %d", rec.Code)
	}
}

func TestTerraform_RWEB62_NodeName(t *testing.T) {
	for _, tc := range []struct{ doc, fb, want string }{
		{"hostname: FW-A\n", "x", "fw-a"},
		{"hostname: fw.a_b\n", "x", "fw-a-b"},
		{"schema_version: 2\n", "Peer One", "peer-one"},
		{"hostname: 1box\n", "x", "node1box"},
	} {
		if got := tfNodeName(tc.doc, tc.fb); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.doc, got, tc.want)
		}
	}
}

// TestBootstrap_RWEB61_ReviewOffersTheDocument: the review serves the minimal document as a download and names the route texts (R-WEB-64).
func TestBootstrap_RWEB61_ReviewOffersTheDocument(t *testing.T) {
	f := newEnforced(t)
	f.toReview(t)
	rec := f.do(http.MethodGet, "/review/bootstrap", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("bootstrap: %d %v", rec.Code, rec.Header())
	}
	b := rec.Body.String()
	if !strings.Contains(b, "api") || strings.Contains(b, "reservations") || strings.Contains(b, "range:") {
		t.Errorf("not the minimal document:\n%s", b)
	}
	if msgs := Validate([]byte(b)); len(msgs) > 0 {
		t.Errorf("not valid: %v", msgs)
	}
	page := text(f.do(http.MethodGet, "/review", nil, nil).Body.String())
	for _, want := range []string{"dmzctl installer enable", "dmzctl installer dialog", "dmzctl webbs on --listen ADDR", "sudo dmzd-webbs install"} {
		if !strings.Contains(page, want) {
			t.Errorf("RWEB64: the review lacks %q", want)
		}
	}
}
