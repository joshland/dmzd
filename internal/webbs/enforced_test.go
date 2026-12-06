// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The enforced flow (R-WEB-46, R-WEB-48 to R-WEB-50, R-WEB-54, R-WEB-55). The other tests of this package run with the gate open (flowFreeDefault, see
// TestMain); the tests here close it again.

func TestMain(m *testing.M) {
	flowFreeDefault = true
	os.Exit(m.Run())
}

// newEnforced is a logged-in server whose flow gate is closed.
func newEnforced(t *testing.T) *flow {
	t.Helper()
	f := newFlow(t, 5)
	f.s.flowFree = false
	f.login("testcode")
	return f
}

func (f *flow) deviceDone() {
	f.t.Helper()
	rec := f.do(http.MethodPost, "/draft", formValues(standalone()), nil)
	if rec.Code != http.StatusOK || !f.s.flow.Done(StepDevice) {
		f.t.Fatalf("the device step did not complete: %d", rec.Code)
	}
}

// deviceYAML is the draft of standalone() with edits.
func deviceYAML(t *testing.T, edit func(*Form)) string {
	t.Helper()
	fm := standalone()
	if edit != nil {
		edit(&fm)
	}
	b, msgs, err := Draft(fm)
	if err != nil || len(msgs) > 0 {
		t.Fatalf("draft: %v %v", err, msgs)
	}
	return string(b)
}

const testDNS = "\ndns:\n  upstream:\n    mode: forward\n    servers: [9.9.9.9]\n"

const testReport = `# OPNsense migration report

2 to review, 1 not migrated, 3 mapped.

## To review or fill in

- **dhcp lan**: the range 10.10.0.100-10.10.0.200 was kept
- **wan**: the WAN gateway needs a check

## Not migrated

- **plugins and services**: os-frr is not carried over

## Mapped

- **dns**: forwarders
- **static routes**: 1 route(s)
- **firewall**: 3 rules
`

func (f *flow) loadImport(yaml string) *httptest.ResponseRecorder {
	return f.do(http.MethodPost, "/edit/load", url.Values{"yaml": {yaml}, "report": {testReport}}, nil)
}

func (f *flow) toWalk(t *testing.T) {
	t.Helper()
	f.deviceDone()
	if rec := f.loadImport(deviceYAML(t, nil) + testDNS); rec.Code != http.StatusSeeOther {
		t.Fatalf("load: %d %s", rec.Code, rec.Body.String())
	}
}

func (f *flow) walkAll(t *testing.T) {
	t.Helper()
	for _, a := range WalkAreas {
		rec := f.do(http.MethodPost, "/walk/answer", url.Values{"area": {string(a)}, "answer": {"accepted"}}, nil)
		if rec.Code != http.StatusSeeOther && rec.Code != http.StatusOK {
			t.Fatalf("answer %s: %d %s", a, rec.Code, rec.Body.String())
		}
	}
	if rec := f.do(http.MethodPost, "/walk/finish", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("finish: %d %s", rec.Code, rec.Body.String())
	}
}

func text(page string) string {
	return html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, " "))
}

// ---- the state machine

// TestFlowUnit_RWEB46_StateMachine: a step is allowed only after the ones before it are complete; the answer says which step is next and why.
func TestFlowUnit_RWEB46_StateMachine(t *testing.T) {
	f := NewFlow()
	for _, tc := range []struct {
		step Step
		ok   bool
		next Step
	}{{StepDevice, true, StepDevice}, {StepImport, false, StepDevice}, {StepWalk, false, StepDevice}, {StepReview, false, StepDevice}} {
		ok, next, why := f.Allowed(tc.step)
		if ok != tc.ok || (!ok && (next != tc.next || why == "")) {
			t.Errorf("%s: %v %s %q", tc.step, ok, next, why)
		}
	}
	f.Complete(StepDevice)
	if ok, _, _ := f.Allowed(StepImport); !ok {
		t.Error("import after device")
	}
	if ok, next, _ := f.Allowed(StepReview); ok || next != StepImport {
		t.Errorf("review after device: %v %s", ok, next)
	}
	f.Complete(StepImport)
	for _, a := range WalkAreas {
		if err := f.SetAnswer(a, AnswerAccepted); err != nil {
			t.Fatal(err)
		}
	}
	f.Complete(StepWalk)
	if ok, _, _ := f.Allowed(StepReview); !ok {
		t.Error("review after the walk")
	}
	if err := f.Back(StepDevice); err != nil {
		t.Fatal(err)
	}
	if ok, next, _ := f.Allowed(StepReview); ok || next != StepDevice {
		t.Errorf("review after going back: %v %s", ok, next)
	}
	if f.Current() != StepDevice {
		t.Errorf("current = %s", f.Current())
	}
	if err := f.Back(StepReview); err == nil {
		t.Error("back to a later step must fail")
	}
}

// TestFlowUnit_RWEB46_WalkAreasInFixedOrder: the areas are listed in a fixed order; since R-WEB-67 any of them may be answered first.
func TestFlowUnit_RWEB46_WalkAreasInFixedOrder(t *testing.T) {
	f := NewFlow()
	if err := f.SetAnswer(AreaDHCP, AnswerAccepted); err != nil {
		t.Fatalf("DHCP answered before interfaces: %v", err)
	}
	if err := f.SetAnswer(AreaInterfaces, "maybe"); err == nil {
		t.Fatal("an answer that is not accepted, changed or deferred")
	}
	want := []WalkArea{AreaInterfaces, AreaDHCP, AreaDNS, AreaFirewall, AreaRoutes, AreaRouting, AreaOther}
	if len(WalkAreas) != len(want) {
		t.Fatalf("areas: %v", WalkAreas)
	}
	for i := range want {
		if WalkAreas[i] != want[i] {
			t.Errorf("area %d: %s want %s", i, WalkAreas[i], want[i])
		}
	}
}

// ---- the routes

// TestFlow_RWEB67_EveryStepOpensAtAnyTime: no step gates another (R-WEB-67 replaced the order of R-WEB-46): with nothing done every step's page opens and
// the bar links all four; the review is the one exit and saves nothing without a valid draft.
func TestFlow_RWEB67_EveryStepOpensAtAnyTime(t *testing.T) {
	f := newEnforced(t)
	for _, path := range []string{"/import", "/edit", "/walk", "/review"} {
		if rec := f.do(http.MethodGet, path, nil, nil); rec.Code != http.StatusOK {
			t.Errorf("GET %s with nothing done: %d", path, rec.Code)
		}
	}
	bar := f.do(http.MethodGet, "/flow", nil, nil).Body.String()
	for _, st := range Steps {
		if !strings.Contains(bar, `href="`+stepHref(st)+`"`) {
			t.Errorf("the bar does not link %s", st)
		}
	}
	rec := f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !strings.Contains(text(rec.Body.String()), "There is no draft yet") {
		t.Errorf("a review save with no draft: %d\n%s", rec.Code, text(rec.Body.String()))
	}
	if f.s.edit.YAML != "" {
		t.Error("a refused save changed the editor")
	}
}

func TestFlow_RWEB46_DeviceCompletesOnAValidDraftOnly(t *testing.T) {
	f := newEnforced(t)
	bad := standalone()
	bad.WANMAC = "nope"
	f.do(http.MethodPost, "/draft", formValues(bad), nil)
	if f.s.flow.Done(StepDevice) {
		t.Fatal("an invalid draft completed step 1")
	}
	f.deviceDone()
	if rec := f.do(http.MethodGet, "/import", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("import after the device: %d", rec.Code)
	}
}

func TestFlow_RWEB46_BackWorks(t *testing.T) {
	f := newEnforced(t)
	f.toWalk(t)
	if rec := f.do(http.MethodPost, "/flow/back", url.Values{"to": {"device"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("back: %d %s", rec.Code, rec.Body.String())
	}
	if f.s.flow.Current() != StepDevice {
		t.Fatalf("current %s", f.s.flow.Current())
	}
	if rec := f.do(http.MethodGet, "/walk", nil, nil); rec.Code != http.StatusOK { // R-WEB-67: going back gates nothing
		t.Fatalf("walk after back to the device: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/flow/back", url.Values{"to": {"review"}}, nil); rec.Code != http.StatusConflict {
		t.Fatalf("back to a later step: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/flow/back", url.Values{"to": {"nowhere"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("back to a step that does not exist: %d", rec.Code)
	}
}

// TestFlow_RWEB46_BackToDeviceListsConflicts: the new device is checked against the import; a renamed NIC, a moved address or a changed zone is listed and has
// to be answered; what still holds (the DNS answer) is kept.
func TestFlow_RWEB46_BackToDeviceListsConflicts(t *testing.T) {
	f := newEnforced(t)
	f.toWalk(t)
	// the import says what it maps; answer two areas
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"interfaces"}, "answer": {"accepted"}}, nil)
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"dhcp"}, "answer": {"deferred"}}, nil)
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"dns"}, "answer": {"accepted"}}, nil)
	f.do(http.MethodPost, "/flow/back", url.Values{"to": {"device"}}, nil)
	// the admin moves the LAN address and renames the LAN NIC
	nf := standalone()
	nf.LANAddress = "10.20.0.1/24"
	nf.DHCPFrom, nf.DHCPTo = "10.20.0.100", "10.20.0.253"
	nf.LANMAC = "aa:bb:cc:dd:ee:22"
	if rec := f.do(http.MethodPost, "/draft", formValues(nf), nil); rec.Code != http.StatusOK {
		t.Fatalf("draft: %d", rec.Code)
	}
	cs := f.s.flow.Conflicts()
	if len(cs) == 0 {
		t.Fatal("no conflicts listed")
	}
	kinds := map[string]bool{}
	for _, c := range cs {
		kinds[c.Kind] = true
		if c.Device == "" || c.Import == "" || c.Path == "" || c.Choice != "" {
			t.Errorf("conflict %+v", c)
		}
	}
	if !kinds["moved address"] || !kinds["renamed NIC"] {
		t.Errorf("kinds %v", kinds)
	}
	// R-WEB-67: an unanswered conflict colours its box red, and the review (the one exit) refuses while it is
	red := ""
	for _, b := range f.s.boxes() {
		if b.Colour == Red {
			red = b.Name
		}
	}
	if red == "" {
		t.Fatal("no box is red with unanswered conflicts")
	}
	if rec := f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil); !strings.Contains(text(rec.Body.String()), "Not ready: the "+red+" box is red") {
		t.Fatalf("the review saved with unanswered conflicts: %d\n%s", rec.Code, text(rec.Body.String()))
	}
	page := text(f.do(http.MethodGet, "/flow", nil, nil).Body.String())
	for _, c := range cs {
		if !strings.Contains(page, c.Path) || !strings.Contains(page, c.Device) || !strings.Contains(page, c.Import) {
			t.Errorf("the flow page does not list %+v", c)
		}
	}
	// the DNS answer still holds; the interfaces answer was reset by the conflict
	if f.s.flow.Answer(AreaDNS) != AnswerAccepted || f.s.flow.Answer(AreaInterfaces) != "" {
		t.Errorf("answers: dns=%q interfaces=%q", f.s.flow.Answer(AreaDNS), f.s.flow.Answer(AreaInterfaces))
	}
	// answer them all: keep the device
	form := url.Values{}
	for _, c := range cs {
		form.Set("c."+c.ID, "device")
	}
	if rec := f.do(http.MethodPost, "/flow/conflicts", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("conflicts: %d %s", rec.Code, rec.Body.String())
	}
	if in := f.s.boxInput(); len(in.Conflicts) != 0 {
		t.Errorf("conflicts still colour boxes after they were answered: %v", in.Conflicts)
	}
	if !strings.Contains(f.s.edit.YAML, "10.20.0.1/24") {
		t.Error("keeping the device did not put the new device value in the file")
	}
}

func TestFlow_RWEB46_StandaloneHidesPairPartsNotSteps(t *testing.T) {
	f := newEnforced(t)
	page := text(f.do(http.MethodGet, "/flow", nil, nil).Body.String())
	for _, st := range Steps {
		if !strings.Contains(page, st.Title()) {
			t.Errorf("step %s is not on the page", st)
		}
	}
	for _, st := range Steps {
		alone, pair := Expectation(st, false), Expectation(st, true)
		if strings.Contains(strings.Join(alone.Lines(), "\n"), "peer") {
			t.Errorf("%s: the standalone text mentions the peer", st)
		}
		if st != StepReview && len(pair.Lines()) <= len(alone.Lines()) {
			t.Errorf("%s: a pair has no extra part", st)
		}
	}
	if strings.Contains(page, "peer") {
		t.Errorf("a standalone box shows a pair part:\n%s", page)
	}
}

func TestFlow_RWEB46_NoExportMaySkipStepsTwoAndThree(t *testing.T) {
	f := newEnforced(t)
	if rec := f.do(http.MethodPost, "/flow/skip", url.Values{}, nil); rec.Code != http.StatusConflict {
		t.Fatalf("skip before the device: %d", rec.Code)
	}
	f.deviceDone()
	if rec := f.do(http.MethodGet, "/review", nil, nil); rec.Code != http.StatusOK { // R-WEB-67: the skip records, it does not open the review
		t.Fatalf("review without a skip: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/flow/skip", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("skip: %d %s", rec.Code, rec.Body.String())
	}
	rec := f.do(http.MethodGet, "/review", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("review after the skip: %d", rec.Code)
	}
	if !strings.Contains(text(rec.Body.String()), "skipped") {
		t.Error("the review does not say that steps 2 and 3 were skipped")
	}
	if !strings.Contains(text(f.do(http.MethodGet, "/flow", nil, nil).Body.String()), "skipped") {
		t.Error("the flow page does not say so")
	}
}

// ---- step 2: the import onto the device

func TestImport_RWEB48_NeverOverwritesADeviceValueWithoutAChoice(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	imp := deviceYAML(t, func(fm *Form) {
		fm.Hostname = "old-box"
		fm.LANAddress = "192.168.1.1/24"
		fm.DHCPFrom, fm.DHCPTo = "192.168.1.100", "192.168.1.200"
	})
	imp = strings.Replace(imp, "aa:bb:cc:dd:ee:02", "FILL-IN-MAC-OF-vtnet1", 1)
	if rec := f.loadImport(imp); rec.Code != http.StatusSeeOther {
		t.Fatalf("load %d %s", rec.Code, rec.Body.String())
	}
	got := f.s.edit.YAML
	if !strings.Contains(got, "fw-a") || strings.Contains(got, "old-box") || !strings.Contains(got, "10.10.0.1/24") {
		t.Errorf("a device value was overwritten:\n%s", got)
	}
	if strings.Contains(got, "FILL-IN-MAC") {
		t.Errorf("a placeholder was not filled from the device:\n%s", got)
	}
	cs := f.s.flow.Conflicts()
	paths := map[string]Conflict{}
	for _, c := range cs {
		paths[c.Path] = c
	}
	if c, ok := paths["hostname"]; !ok || c.Device != "fw-a" || c.Import != "old-box" {
		t.Errorf("hostname conflict: %+v (%v)", c, paths)
	}
	// the page shows both values and the choice
	page := f.do(http.MethodGet, "/flow", nil, nil).Body.String()
	if !strings.Contains(text(page), "old-box") || !strings.Contains(page, `name="c.hostname"`) {
		t.Errorf("the choice is not shown:\n%s", text(page))
	}
	// the admin picks the import for the hostname, the device for the rest
	form := url.Values{}
	for _, c := range cs {
		form.Set("c."+c.ID, "device")
	}
	form.Set("c.hostname", "import")
	if rec := f.do(http.MethodPost, "/flow/conflicts", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("answer: %d %s", rec.Code, rec.Body.String())
	}
	got = f.s.edit.YAML
	if !strings.Contains(got, "old-box") || !strings.Contains(got, "10.10.0.1/24") {
		t.Errorf("the choice was not applied:\n%s", got)
	}
	// an unanswered conflict is refused, not defaulted
	if rec := f.do(http.MethodPost, "/flow/conflicts", url.Values{"c.hostname": {"bogus"}}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("a choice that is not device or import: %d", rec.Code)
	}
}

// ---- step 3: the walk

// TestWalk_RWEB67_AnyAreaInAnyOrder: the walk shows one area at a time, the first unvisited by default, and any area opens and is answered in any order
// (R-WEB-67 replaced R-WEB-49's order); finishing still needs every area visited.
func TestWalk_RWEB67_AnyAreaInAnyOrder(t *testing.T) {
	f := newEnforced(t)
	f.toWalk(t)
	rec := f.do(http.MethodGet, "/walk", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("walk: %d", rec.Code)
	}
	tx := text(rec.Body.String())
	for _, want := range []string{"Interfaces and zones", "old value", "Proposed dmzd value", "Why", "wan: the WAN gateway needs a check"} {
		if !strings.Contains(tx, want) {
			t.Errorf("the first area lacks %q:\n%s", want, tx)
		}
	}
	if strings.Contains(tx, "DNS") && strings.Contains(tx, "Area 3") {
		t.Error("a later area is shown with the first")
	}
	if rec := f.do(http.MethodGet, "/walk?area=dns", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("a later area first: %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"dns"}, "answer": {"accepted"}}, nil); rec.Code != http.StatusSeeOther || f.s.flow.Answer(AreaDNS) != AnswerAccepted {
		t.Errorf("answering a later area first: %d %q", rec.Code, f.s.flow.Answer(AreaDNS))
	}
	if rec := f.do(http.MethodPost, "/walk/finish", url.Values{}, nil); rec.Code != http.StatusConflict {
		t.Errorf("finishing before every area was visited: %d", rec.Code)
	}
}

func TestWalk_RWEB49_ChangedAppliesTheFieldsDeferredKeepsThem(t *testing.T) {
	f := newEnforced(t)
	f.toWalk(t)
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"interfaces"}, "answer": {"accepted"}}, nil)
	page := f.do(http.MethodGet, "/walk?area=dhcp", nil, nil).Body.String()
	pf := formAt(t, page, "/walk/answer")
	var fromName string
	for k := range pf.Fields {
		if strings.HasSuffix(k, "/dhcp/range") {
			fromName = k
		}
	}
	if fromName == "" {
		t.Fatalf("no DHCP range field in the area's editor: %v", pf.Fields)
	}
	pf.Fields.Set(fromName, "10.10.0.150 - 10.10.0.253")
	pf.Fields.Set("answer", "changed")
	if rec := f.postForm(pf); rec.Code != http.StatusSeeOther {
		t.Fatalf("changed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(f.s.edit.YAML, "10.10.0.150") {
		t.Errorf("the change was not applied:\n%s", f.s.edit.YAML)
	}
	if f.s.flow.Answer(AreaDHCP) != AnswerChanged {
		t.Errorf("answer %q", f.s.flow.Answer(AreaDHCP))
	}
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"dns"}, "answer": {"deferred"}}, nil)
	if f.s.flow.Answer(AreaDNS) != AnswerDeferred {
		t.Errorf("answer %q", f.s.flow.Answer(AreaDNS))
	}
}

func TestWalk_RWEB49_CompleteWhenEveryAreaIsVisited(t *testing.T) {
	f := newEnforced(t)
	f.toWalk(t)
	if ok, _, _ := f.s.flow.Allowed(StepReview); ok {
		t.Fatal("review before the walk")
	}
	f.walkAll(t)
	if !f.s.flow.Done(StepWalk) {
		t.Fatal("the walk is not complete")
	}
	if rec := f.do(http.MethodGet, "/review", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("review: %d", rec.Code)
	}
}

// ---- step 4: the review

func TestReview_RWEB50_ContentsAndEndings(t *testing.T) {
	f := newEnforced(t)
	f.toWalk(t)
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"interfaces"}, "answer": {"accepted"}}, nil)
	pf := formAt(t, f.do(http.MethodGet, "/walk?area=dhcp", nil, nil).Body.String(), "/walk/answer")
	for k := range pf.Fields {
		if strings.HasSuffix(k, "/dhcp/range") {
			pf.Fields.Set(k, "10.10.0.150 - 10.10.0.253")
		}
	}
	pf.Fields.Set("answer", "changed")
	f.postForm(pf)
	for _, a := range WalkAreas[2:] {
		f.do(http.MethodPost, "/walk/answer", url.Values{"area": {string(a)}, "answer": {"accepted"}}, nil)
	}
	f.do(http.MethodPost, "/walk/finish", url.Values{}, nil)
	rec := f.do(http.MethodGet, "/review", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("review: %d", rec.Code)
	}
	body := rec.Body.String()
	tx := text(body)
	for _, want := range []string{
		"Changes against the converted file", "10.10.0.150", // whole file and the diff
		"Validator", "Zone policies", "Open secrets", "Not carried over", "os-frr is not carried over",
		"Save and install", "Write a Terraform plan", "Bootstrap document for the box", "How does this reach the box?", "dmzctl host check --tf-ready", "Draft only",
	} {
		if !strings.Contains(tx, want) {
			t.Errorf("the review lacks %q", want)
		}
	}
	if !strings.Contains(body, `action="/review/save"`) || !strings.Contains(body, `action="/review/terraform"`) {
		t.Error("endings are not wired")
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Error("the review has a script")
	}
	// draft only writes the file and does not end the run
	rec = f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("draft only: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.ReadFile(filepath.Join(f.out, "gateway.yml")); err != nil {
		t.Fatalf("no draft: %v", err)
	}
	select {
	case <-f.s.saved:
		t.Error("draft only ended the run")
	default:
	}
	// save and install ends the run (the console offers the install)
	rec = f.do(http.MethodPost, "/review/save", url.Values{"ending": {"install"}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d", rec.Code)
	}
	select {
	case <-f.s.saved:
	default:
		t.Error("save and install did not report the save")
	}
}

func TestReview_RWEB50_InvalidFileIsNotSaved(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	f.do(http.MethodPost, "/flow/skip", url.Values{}, nil)
	f.s.mu.Lock()
	f.s.edit.YAML = "hostname: x\n"
	f.s.mu.Unlock()
	rec := f.do(http.MethodPost, "/review/save", url.Values{"ending": {"install"}}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(text(rec.Body.String())), "not valid") {
		t.Fatalf("invalid save: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(f.out, "gateway.yml")); err == nil {
		t.Fatal("an invalid file was written")
	}
}

// ---- expectations

func TestExpect_RWEB54_EveryStepSaysAsksChangesNextBack(t *testing.T) {
	for _, st := range Steps {
		for _, paired := range []bool{false, true} {
			e := Expectation(st, paired)
			if e.Asks == "" || e.Changes == "" || e.Next == "" || e.Back == "" {
				t.Errorf("%s: %+v", st, e)
			}
			if !strings.Contains(e.Changes, "/etc") {
				t.Errorf("%s: the text does not say what happens under /etc: %q", st, e.Changes)
			}
		}
	}
	if !strings.Contains(Expectation(StepDevice, false).Changes, "nothing under /etc") {
		t.Error("step 1 must say that nothing under /etc changes")
	}
}

func TestExpect_RWEB54_PageAndConsoleShowTheSameText(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	pages := map[Step]string{
		StepDevice: f.do(http.MethodGet, "/flow?step=device", nil, nil).Body.String(),
		StepImport: f.do(http.MethodGet, "/flow?step=import", nil, nil).Body.String(),
	}
	f.do(http.MethodPost, "/flow/skip", url.Values{}, nil)
	pages[StepWalk] = f.do(http.MethodGet, "/flow?step=walk", nil, nil).Body.String()
	pages[StepReview] = f.do(http.MethodGet, "/review", nil, nil).Body.String()
	for st, body := range pages {
		tx := strings.Join(strings.Fields(text(body)), " ")
		for _, line := range Expectation(st, false).Lines() {
			if !strings.Contains(tx, strings.Join(strings.Fields(line), " ")) {
				t.Errorf("%s: the page lacks the console line %q", st, line)
			}
		}
		if ExpectationText(st, false) == "" || !strings.Contains(ExpectationText(st, false), Expectation(st, false).Asks) {
			t.Errorf("%s: console text", st)
		}
	}
}

// ---- state and resume

func TestState_RWEB55_StepNamesAreWrittenAndResumed(t *testing.T) {
	home := t.TempDir()
	act, err := OpenActivity(home)
	if err != nil {
		t.Fatal(err)
	}
	f := newEnforced(t)
	f.s.opt.Activity = act
	f.deviceDone()
	st := readState(t, home)
	if st.Flow != "device" {
		t.Fatalf("state flow = %q (%+v)", st.Flow, st)
	}
	f.loadImport(deviceYAML(t, nil) + testDNS)
	if st := readState(t, home); st.Flow != "import" || st.Step != StepConverted {
		t.Fatalf("after the import: %+v", st) // the existing events stay
	}
	f.do(http.MethodPost, "/walk/answer", url.Values{"area": {"interfaces"}, "answer": {"deferred"}}, nil)
	if st := readState(t, home); st.Walk["interfaces"] != "deferred" {
		t.Errorf("answers are not kept: %+v", st)
	}
	for _, a := range WalkAreas[1:] {
		f.do(http.MethodPost, "/walk/answer", url.Values{"area": {string(a)}, "answer": {"accepted"}}, nil)
	}
	f.do(http.MethodPost, "/walk/finish", url.Values{}, nil)
	if st := readState(t, home); st.Flow != "walk" {
		t.Fatalf("after the walk: %+v", st)
	}
	next, _ := OpenActivity(home) // the next start
	got := next.LastTime()
	for _, want := range []string{"last time:", "walk", "memory", "convert"} {
		if !strings.Contains(got, want) {
			t.Errorf("last time lacks %q: %s", want, got)
		}
	}
	for _, tc := range []struct{ flow, want string }{
		{"device", "step 2"}, {"import", "memory"}, {"review", "step 4"},
	} {
		a := &Activity{Prev: &StepState{Step: StepConverted, Flow: tc.flow}}
		if got := a.LastTime(); !strings.Contains(got, "last time:") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", tc.flow, got)
		}
	}
	// the answers of the last run are shown on the walk, not applied
	g := newEnforced(t)
	g.s.flow.Previous(next.Prev.Walk)
	g.toWalk(t)
	if !strings.Contains(text(g.do(http.MethodGet, "/walk", nil, nil).Body.String()), "last time you chose: deferred") {
		t.Error("the walk does not show the previous answer")
	}
	if g.s.flow.Answer(AreaInterfaces) != "" {
		t.Error("a previous answer was applied")
	}
}

func readState(t *testing.T, home string) StepState {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, ".dmzd", "webbs.state"))
	if err != nil {
		t.Fatal(err)
	}
	var st StepState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}
