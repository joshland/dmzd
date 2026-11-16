// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// flow is one server with a known code, its output folder, and the handler the tests post to.
type flow struct {
	t   *testing.T
	s   *Server
	h   http.Handler
	out string
	ck  *http.Cookie
}

func newFlow(t *testing.T, attempts int) *flow {
	t.Helper()
	out := t.TempDir()
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: out, StateDir: t.TempDir(), Code: "testcode", Attempts: attempts})
	if err != nil {
		t.Fatal(err)
	}
	return &flow{t: t, s: s, h: s.routes(), out: out}
}

func (f *flow) do(method, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if f.ck != nil {
		req.AddCookie(f.ck)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

// login posts the code and keeps the session cookie.
func (f *flow) login(code string) *httptest.ResponseRecorder {
	rec := f.do(http.MethodPost, "/login", url.Values{"code": {code}}, nil)
	for _, c := range rec.Result().Cookies() {
		if c.Name == "webbs" {
			f.ck = c
		}
	}
	return rec
}

// form is the admin's fields for a shape, as the page posts them.
func formValues(f Form) url.Values {
	v := url.Values{"topology": {f.Topology}, "hostname": {f.Hostname}, "wan_name": {f.WANName}, "wan_mac": {f.WANMAC},
		"wan_address": {f.WANAddress}, "wan_gateway": {f.WANGateway}, "wan_dns": {strings.Join(f.WANDNS, ", ")},
		"lan_name": {f.LANName}, "lan_mac": {f.LANMAC}, "lan_address": {f.LANAddress}, "dhcp_from": {f.DHCPFrom}, "dhcp_to": {f.DHCPTo},
		"role": {f.Role}, "ha_mac": {f.HAMAC}, "ha_name": {f.HAName}, "ha_address": {f.HAAddr}, "ha_peer": {f.HAPeer},
		"vip_wan": {f.VIPWAN}, "vip_lan": {f.VIPLAN}, "vrid": {"10"}, "peer_lan": {f.PeerLAN}, "witness": {f.Witness}}
	if f.DHCP {
		v.Set("dhcp", "on")
	}
	if f.LANDNS {
		v.Set("lan_dns", "on")
	}
	return v
}

// TestLogin_OneTimeCode_RWEB2: a wrong code is refused and counted, a right code opens a session with a Secure HttpOnly cookie, and
// a second login is refused.
func TestLogin_OneTimeCode_RWEB2(t *testing.T) {
	f := newFlow(t, 5)
	if rec := f.do(http.MethodGet, "/", nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("form without a session: %d", rec.Code)
	}
	if rec := f.login("wrong"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "wrong") {
		t.Fatalf("wrong code: %d", rec.Code)
	}
	rec := f.login("testcode")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("right code: %d", rec.Code)
	}
	var ck *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "webbs" {
			ck = c
		}
	}
	if ck == nil || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie not Secure/HttpOnly/Strict: %+v", ck)
	}
	if rec := f.do(http.MethodGet, "/", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("form with the session: %d", rec.Code)
	}
	if rec := f.login("testcode"); rec.Code != http.StatusForbidden {
		t.Fatalf("second login: %d, want 403", rec.Code)
	}
}

// TestLogin_StopsAfterWrongCodes_RWEB2: after the allowed wrong codes the server stops.
func TestLogin_StopsAfterWrongCodes_RWEB2(t *testing.T) {
	f := newFlow(t, 2)
	f.login("no")
	f.login("no")
	select {
	case err := <-f.s.stop:
		if err == nil || !strings.Contains(err.Error(), "wrong codes") {
			t.Fatalf("stop reason: %v", err)
		}
	default:
		t.Fatal("server did not stop after the wrong codes")
	}
}

// TestPost_RefusesOtherSites_RWEB3: a post stating another origin is refused, even with a session.
func TestPost_RefusesOtherSites_RWEB3(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	rec := f.do(http.MethodPost, "/draft", formValues(standalone()), map[string]string{"Origin": "https://evil.example"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/draft", formValues(standalone()), map[string]string{"Origin": "https://127.0.0.1:8444"}); rec.Code != http.StatusOK {
		t.Fatalf("own origin: %d", rec.Code)
	}
}

// TestFlow_Shapes_RWEB7 runs check, then save, for each shape: the saved file is the draft and the shared keys are named.
func TestFlow_Shapes_RWEB7(t *testing.T) {
	cases := []struct {
		name string
		f    Form
		want string
	}{
		{"standalone", standalone(), "hostname: fw-a"},
		{"vip-ha", vipHA(), "vip:"},
		{"shared-ha", sharedHA(), "peer_lan: 10.20.0.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlow(t, 5)
			f.login("testcode")
			rec := f.do(http.MethodPost, "/draft", formValues(tc.f), nil)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Save gateway.yml") || !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("check: %d, missing %q", rec.Code, tc.want)
			}
			if strings.Contains(rec.Body.String(), "Not valid yet") {
				t.Fatalf("valid %s refused:\n%s", tc.name, rec.Body.String())
			}
			rec = f.do(http.MethodPost, "/save", formValues(tc.f), nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("save: %d", rec.Code)
			}
			select {
			case sv := <-f.s.saved:
				b, err := os.ReadFile(filepath.Join(f.out, "gateway.yml"))
				if err != nil || sv.Path != filepath.Join(f.out, "gateway.yml") {
					t.Fatalf("saved %+v, read %v", sv, err)
				}
				if msgs := Validate(b); len(msgs) != 0 {
					t.Fatalf("saved file does not validate: %v", msgs)
				}
				if !strings.Contains(string(b), tc.want) {
					t.Fatalf("saved file lacks %q", tc.want)
				}
			default:
				t.Fatal("save did not report the file")
			}
		})
	}
}

// TestSave_RefusesAnInvalidDraft_RWEB7: a save whose form does not validate writes nothing.
func TestSave_RefusesAnInvalidDraft_RWEB7(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	bad := standalone()
	bad.WANMAC = "not-a-mac"
	rec := f.do(http.MethodPost, "/save", formValues(bad), nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Not valid yet") {
		t.Fatalf("invalid save: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(f.out, "gateway.yml")); err == nil {
		t.Fatal("an invalid draft was written")
	}
}

// TestSave_KeepsThePreviousFile_RWEB7: saving over an existing gateway.yml keeps the old one as gateway.yml.previous.
func TestSave_KeepsThePreviousFile_RWEB7(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	old := filepath.Join(f.out, "gateway.yml")
	if err := os.WriteFile(old, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.do(http.MethodPost, "/save", formValues(standalone()), nil)
	prev, err := os.ReadFile(old + ".previous")
	if err != nil || string(prev) != "old\n" {
		t.Fatalf("previous copy: %q, %v", prev, err)
	}
}
