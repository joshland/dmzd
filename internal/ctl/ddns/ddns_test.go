// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const doc = `schema_version: 2
hostname: fw
wan: {name: wan0, match: {name: eth0}, address: dhcp}
lan: {name: lan0, match: {name: eth1}, address: 10.20.0.1/24, dhcp: {enabled: false}}
ddns:
  - {provider: route53, name: home.example.com, secret_file: /etc/dmz/ddns/route53.secret, ttl: 60}
  - {provider: route53, name: vpn.example.com, zone: ZFIXED, secret_file: /etc/dmz/ddns/route53.secret}
`

type env struct {
	t        *testing.T
	root     string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
	mu       sync.Mutex
	reqs     []string // "METHOD path?query" and, for a POST, the body
	fail     bool
}

func newEnv(t *testing.T, secretMode os.FileMode) *env {
	e := &env{t: t, root: t.TempDir(), out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}}
	os.WriteFile(filepath.Join(e.root, "gateway.yml"), []byte(doc), 0o644)
	sec := filepath.Join(e.root, "etc/dmz/ddns/route53.secret")
	os.MkdirAll(filepath.Dir(sec), 0o700)
	os.WriteFile(sec, []byte("AKIAEXAMPLE:not-a-real-secret\n"), secretMode)
	e.run.On(`^ip -j -4 addr show dev wan0$`, apply.Result{Stdout: `[{"addr_info": [{"scope": "global", "local": "198.51.100.7"}]}]`})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.reqs = append(e.reqs, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" "+string(b))
		e.mu.Unlock()
		if e.fail {
			w.WriteHeader(403)
			io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`)
			return
		}
		if r.Method == "GET" {
			io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/ZFOUND</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`)
			return
		}
		io.WriteString(w, `<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`)
	}))
	t.Cleanup(srv.Close)
	old := Route53
	Route53 = func() *dd.Route53 {
		c := dd.NewRoute53()
		c.Endpoint = srv.URL
		c.HTTP.Transport = srv.Client().Transport
		return c
	}
	t.Cleanup(func() { Route53 = old })
	return e
}

func (e *env) ctx() *cli.Ctx {
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": filepath.Join(e.root, "gateway.yml")}
	return &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: func() time.Time { return time.Unix(1764158400, 0) }, Ctx: context.Background()}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	return cli.Execute(e.ctx(), &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"ddns"}, args...))
}

func (e *env) state() map[string]Entry {
	var st map[string]Entry
	b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/dmz/ddns.json"))
	json.Unmarshal(b, &st)
	return st
}

// TestUpdate_RDNS27_SetsEveryNameOnceThenOnlyOnChange: each name gets one UPSERT to the WAN address (a missing zone looked up once and kept, a configured
// one used as it is); --if-changed then sends nothing until the address changes; the secret is in no output or state.
func TestUpdate_RDNS27_SetsEveryNameOnceThenOnlyOnChange(t *testing.T) {
	e := newEnv(t, 0o600)
	if rc := e.ctl("update", "--if-changed"); rc != 0 {
		t.Fatalf("rc %d: %s %s", rc, e.out, e.err)
	}
	// the zone lookup asks for home.example.com, then example.com (the zone); the configured zone needs none
	if len(e.reqs) != 4 || !strings.HasPrefix(e.reqs[0], "GET /2013-04-01/hostedzonesbyname?dnsname=home.example.com&") ||
		!strings.HasPrefix(e.reqs[1], "GET /2013-04-01/hostedzonesbyname?dnsname=example.com&") ||
		!strings.HasPrefix(e.reqs[2], "POST /2013-04-01/hostedzone/ZFOUND/rrset") || !strings.HasPrefix(e.reqs[3], "POST /2013-04-01/hostedzone/ZFIXED/rrset") {
		t.Fatalf("requests:\n%s", strings.Join(e.reqs, "\n"))
	}
	if !strings.Contains(e.reqs[2], "<TTL>60</TTL>") || !strings.Contains(e.reqs[3], "<TTL>300</TTL>") || !strings.Contains(e.reqs[2], "<Value>198.51.100.7</Value>") {
		t.Errorf("bodies:\n%s", strings.Join(e.reqs, "\n"))
	}
	if !strings.Contains(e.out.String(), "home.example.com: 198.51.100.7 (PENDING C1)") {
		t.Errorf("out: %s", e.out)
	}
	st := e.state()
	if h := st["home.example.com"]; !h.OK || h.IP != "198.51.100.7" || h.Zone != "ZFOUND" {
		t.Errorf("state %+v", st)
	}
	if st["vpn.example.com"].Zone != "" {
		t.Errorf("a configured zone was stored: %+v", st)
	}
	raw, _ := os.ReadFile(filepath.Join(e.root, "var/lib/dmz/ddns.json"))
	if strings.Contains(e.out.String()+e.err.String()+string(raw), "not-a-real-secret") {
		t.Error("the secret leaked")
	}
	e.reqs = nil
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(e.reqs) != 0 || !strings.Contains(e.out.String(), "home.example.com: unchanged (198.51.100.7)") {
		t.Errorf("unchanged run: rc %d, %d requests, %s", rc, len(e.reqs), e.out)
	}
	e.run.On(`^ip -j -4 addr show dev wan0$`, apply.Result{Stdout: `[{"addr_info": [{"scope": "global", "local": "198.51.100.9"}]}]`})
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(e.reqs) != 2 || !strings.Contains(e.reqs[0], "ZFOUND/rrset") {
		t.Errorf("changed run: rc %d, requests:\n%s", rc, strings.Join(e.reqs, "\n"))
	}
	e.reqs = nil
	if rc := e.ctl("update", "--name", "vpn.example.com"); rc != 0 || len(e.reqs) != 1 {
		t.Errorf("--name: rc %d, %d requests", rc, len(e.reqs))
	}
}

// TestUpdate_RDNS27_FailureIsRetried: a refused update exits 1 with the provider's reason and is not "unchanged" for the next --if-changed run.
func TestUpdate_RDNS27_FailureIsRetried(t *testing.T) {
	e := newEnv(t, 0o600)
	e.fail = true
	if rc := e.ctl("update", "--if-changed"); rc != 1 || !strings.Contains(e.err.String(), "HTTP 403 AccessDenied: no") {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	e.fail, e.reqs = false, nil
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(e.reqs) == 0 {
		t.Errorf("not retried: rc %d, %d requests", rc, len(e.reqs))
	}
}

// TestUpdate_RDNS27_SecretFileMode: a secret file others can read is refused before any request.
func TestUpdate_RDNS27_SecretFileMode(t *testing.T) {
	e := newEnv(t, 0o644)
	if rc := e.ctl("update"); rc != 1 || !strings.Contains(e.err.String(), "mode 0644; it must be 0600") || len(e.reqs) != 0 {
		t.Errorf("rc %d, %d requests: %s", rc, len(e.reqs), e.err)
	}
}

// TestUpdate_RDNS27_OnlyTheHAMaster: on a pair a node that is not MASTER sends nothing and exits 0; the master sends the WAN VIP when there is one.
func TestUpdate_RDNS27_OnlyTheHAMaster(t *testing.T) {
	e := newEnv(t, 0o600)
	d, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	m.Ha = &model.Ha{}
	os.MkdirAll(filepath.Join(e.root, "run/dmz"), 0o755)
	os.WriteFile(filepath.Join(e.root, "run/dmz/ha.state"), []byte("BACKUP\n"), 0o644)
	if rc := Update(e.ctx(), m, false, ""); rc != 0 || len(e.reqs) != 0 || !strings.Contains(e.out.String(), "not the HA master (state BACKUP)") {
		t.Errorf("backup: rc %d, %d requests, %s", rc, len(e.reqs), e.out)
	}
	os.WriteFile(filepath.Join(e.root, "run/dmz/ha.state"), []byte("MASTER\n"), 0o644)
	if rc := Update(e.ctx(), m, false, ""); rc != 0 || len(e.reqs) != 4 {
		t.Errorf("master: rc %d, %d requests: %s", rc, len(e.reqs), e.err)
	}
}

// TestUpdate_RDNS28_Cloudflare: a Cloudflare entry reads its token from the secret file, finds the zone, creates the missing record and keeps the zone
// in the state; the next run with another address patches it.
func TestUpdate_RDNS28_Cloudflare(t *testing.T) {
	e := newEnv(t, 0o600)
	cfDoc := strings.SplitN(doc, "ddns:", 2)[0] + "ddns:\n  - {provider: cloudflare, name: home.example.com, secret_file: /etc/dmz/ddns/cloudflare.secret}\n"
	os.WriteFile(filepath.Join(e.root, "gateway.yml"), []byte(cfDoc), 0o644)
	os.WriteFile(filepath.Join(e.root, "etc/dmz/ddns/cloudflare.secret"), []byte("tok-not-real\n"), 0o600)
	var reqs []string
	created := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reqs = append(reqs, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" "+string(b))
		if r.Header.Get("Authorization") != "Bearer tok-not-real" {
			w.WriteHeader(403)
			io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
		switch {
		case r.URL.Path == "/client/v4/zones" && r.URL.Query().Get("name") == "example.com":
			io.WriteString(w, `{"success":true,"result":[{"id":"023e105f4ecef8ad9ca31a8372d0c353","name":"example.com"}]}`)
		case r.URL.Path == "/client/v4/zones":
			io.WriteString(w, `{"success":true,"result":[]}`)
		case r.Method == "GET" && created:
			io.WriteString(w, `{"success":true,"result":[{"id":"rec-1","content":"198.51.100.7","ttl":300}]}`)
		case r.Method == "GET":
			io.WriteString(w, `{"success":true,"result":[]}`)
		default:
			created = true
			io.WriteString(w, `{"success":true,"result":{"id":"rec-1"}}`)
		}
	}))
	t.Cleanup(srv.Close)
	old := Cloudflare
	Cloudflare = func() *dd.Cloudflare {
		c := dd.NewCloudflare()
		c.Endpoint = srv.URL + "/client/v4"
		c.HTTP.Transport = srv.Client().Transport
		return c
	}
	t.Cleanup(func() { Cloudflare = old })
	if rc := e.ctl("update", "--if-changed"); rc != 0 || !strings.Contains(e.out.String(), "home.example.com: 198.51.100.7 (created rec-1)") {
		t.Fatalf("rc %d: %s %s\n%s", rc, e.out, e.err, strings.Join(reqs, "\n"))
	}
	if st := e.state()["home.example.com"]; st.Zone != "023e105f4ecef8ad9ca31a8372d0c353" || !st.OK {
		t.Errorf("state %+v", st)
	}
	reqs = nil
	e.run.On(`^ip -j -4 addr show dev wan0$`, apply.Result{Stdout: `[{"addr_info": [{"scope": "global", "local": "198.51.100.9"}]}]`})
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(reqs) != 2 || !strings.HasPrefix(reqs[1], "PATCH /client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/dns_records/rec-1") {
		t.Errorf("rc %d, requests:\n%s", rc, strings.Join(reqs, "\n"))
	}
	if strings.Contains(e.out.String()+e.err.String(), "tok-not-real") {
		t.Error("the token leaked")
	}
}

// TestEdit_RDNS29_AddAndRemove: `ddns add` appends an entry (provider, name normalised, zone and ttl when given, the default secret file) and validates
// the result; a name already listed or an invalid entry is refused and the file is unchanged; `ddns remove` takes a name out, and the last one takes
// the key away.
func TestEdit_RDNS29_AddAndRemove(t *testing.T) {
	e := newEnv(t, 0o600)
	cfgPath := filepath.Join(e.root, "gateway.yml")
	read := func() string { b, _ := os.ReadFile(cfgPath); return string(b) }
	if rc := e.ctl("add", "Office.Example.org.", "--provider", "cloudflare", "--zone", "023e105f4ecef8ad9ca31a8372d0c353", "--ttl", "120", "--no-apply"); rc != 0 {
		t.Fatalf("add: rc %d: %s %s", rc, e.out, e.err)
	}
	d, _ := config.Parse([]byte(read()))
	m, err := model.Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.DDNS) != 3 || !reflect.DeepEqual(m.DDNS[2], model.DDNS{Provider: "cloudflare", Name: "office.example.org", Zone: "023e105f4ecef8ad9ca31a8372d0c353", SecretFile: "/etc/dmz/ddns/cloudflare.secret", TTL: 120}) {
		t.Errorf("entries %+v", m.DDNS)
	}
	if !strings.Contains(e.out.String(), "dmzctl secret set /etc/dmz/ddns/cloudflare.secret") {
		t.Errorf("out: %s", e.out)
	}
	before := read()
	// the same entry again (the script run a second time) is "no change" and succeeds (report-67)
	if rc := e.ctl("add", "office.example.org", "--provider", "cloudflare", "--zone", "023e105f4ecef8ad9ca31a8372d0c353", "--ttl", "120", "--no-apply"); rc != 0 ||
		!strings.Contains(e.out.String(), "no change") || read() != before {
		t.Errorf("same entry again: rc %d: %s %s", rc, e.out, e.err)
	}
	// a wildcard record (report-67)
	if rc := e.ctl("add", "*.lab.example.com", "--provider", "route53", "--no-apply"); rc != 0 {
		t.Errorf("wildcard: rc %d: %s", rc, e.err)
	}
	if rc := e.ctl("remove", "*.lab.example.com", "--no-apply"); rc != 0 || read() != before {
		t.Errorf("wildcard remove: rc %d: %s", rc, e.err)
	}
	for _, args := range [][]string{
		{"add", "home.example.com", "--provider", "route53", "--no-apply"},                          // already listed, other settings
		{"add", "x.example.com", "--provider", "route53", "--secret-file", "/root/k", "--no-apply"}, // invalid: R-SEC-41
		{"remove", "nope.example.com", "--no-apply"},
	} {
		if rc := e.ctl(args...); rc == 0 || read() != before {
			t.Errorf("%v: rc %d, file changed=%v: %s", args, rc, read() != before, e.err)
		}
	}
	for _, n := range []string{"home.example.com", "vpn.example.com", "office.example.org"} {
		if rc := e.ctl("remove", n, "--no-apply"); rc != 0 {
			t.Fatalf("remove %s: rc %d: %s", n, rc, e.err)
		}
	}
	if strings.Contains(read(), "ddns") {
		t.Errorf("the empty list stayed:\n%s", read())
	}
}

// TestSwitch_QDNS13_OffOnAndTheMapForm: `ddns disable` writes {enabled: false, names}, after which an update sends nothing and says why; `enable` turns
// it back on; the same switch again is "no change"; add and remove keep the switch.
func TestSwitch_QDNS13_OffOnAndTheMapForm(t *testing.T) {
	e := newEnv(t, 0o600)
	cfgPath := filepath.Join(e.root, "gateway.yml")
	read := func() *model.Model {
		b, _ := os.ReadFile(cfgPath)
		d, err := config.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(d)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if rc := e.ctl("disable", "--no-apply"); rc != 0 {
		t.Fatalf("disable: rc %d: %s %s", rc, e.out, e.err)
	}
	if m := read(); !m.DDNSOff || len(m.DDNS) != 2 || m.DDNSOn() {
		t.Fatalf("after disable: off=%v, %d names", m.DDNSOff, len(m.DDNS))
	}
	if b, _ := os.ReadFile(cfgPath); !strings.Contains(string(b), "enabled: false") || !strings.Contains(string(b), "names:") {
		t.Errorf("not the map form:\n%s", b)
	}
	if rc := e.ctl("update"); rc != 0 || len(e.reqs) != 0 || !strings.Contains(e.out.String(), "dynamic DNS is off in dmzd.yml (ddns.enabled: false)") {
		t.Errorf("update while off: rc %d, %d requests, %s", rc, len(e.reqs), e.out)
	}
	if rc := e.ctl("disable", "--no-apply"); rc != 0 || !strings.Contains(e.out.String(), "no change") {
		t.Errorf("disable twice: rc %d: %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("add", "x.example.com", "--provider", "route53", "--no-apply"); rc != 0 || !read().DDNSOff || len(read().DDNS) != 3 {
		t.Errorf("add while off: rc %d: %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("enable", "--no-apply"); rc != 0 || read().DDNSOff || !read().DDNSOn() {
		t.Errorf("enable: rc %d: %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("update"); rc != 0 || len(e.reqs) == 0 {
		t.Errorf("update after enable: rc %d, %d requests: %s", rc, len(e.reqs), e.err)
	}
}

// TestSwitch_QDNS13_NothingToSwitch: enable or disable without names is refused and the file is left as it is.
func TestSwitch_QDNS13_NothingToSwitch(t *testing.T) {
	e := newEnv(t, 0o600)
	cfgPath := filepath.Join(e.root, "gateway.yml")
	bare := strings.Split(doc, "ddns:")[0]
	os.WriteFile(cfgPath, []byte(bare), 0o644)
	for _, sw := range []string{"enable", "disable"} {
		if rc := e.ctl(sw, "--no-apply"); rc == 0 || !strings.Contains(e.err.String(), "no ddns names") {
			t.Errorf("%s: rc %d: %s", sw, rc, e.err)
		}
		if b, _ := os.ReadFile(cfgPath); string(b) != bare {
			t.Errorf("%s changed the file:\n%s", sw, b)
		}
	}
}

// TestUpdate_QDNS13_ChangedSettingsAreSentAgain: --if-changed sends a name again when its settings (here the zone) changed, though the address did not.
func TestUpdate_QDNS13_ChangedSettingsAreSentAgain(t *testing.T) {
	e := newEnv(t, 0o600)
	if rc := e.ctl("update", "--if-changed"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	cfgPath := filepath.Join(e.root, "gateway.yml")
	b, _ := os.ReadFile(cfgPath)
	os.WriteFile(cfgPath, []byte(strings.Replace(string(b), "zone: ZFIXED", "zone: ZOTHER", 1)), 0o644)
	e.reqs = nil
	if rc := e.ctl("update", "--if-changed"); rc != 0 || len(e.reqs) != 1 || !strings.Contains(e.reqs[0], "ZOTHER/rrset") ||
		!strings.Contains(e.out.String(), "home.example.com: unchanged") {
		t.Errorf("rc %d, requests:\n%s\nout: %s", rc, strings.Join(e.reqs, "\n"), e.out)
	}
}
