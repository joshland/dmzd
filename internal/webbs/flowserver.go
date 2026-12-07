// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// The enforced flow on the HTTP routes (R-WEB-46 to R-WEB-50, R-WEB-54, R-WEB-55). The state machine is flow.go; this file is the routes and the pages.
// Everything is a server-rendered page: no script, the CSP is unchanged (R-WEB-3, R-WEB-16), and a request for a step that is not open yet is answered with a
// page that says which step is next and why (R-WEB-45), never a bare status.

// flowFreeDefault opens the gate for servers made by New: the tests of single routes (the package's TestMain) set it, the program never does.
var flowFreeDefault bool

// stepHref is where a step lives.
func stepHref(s Step) string {
	switch s {
	case StepImport:
		return "/import"
	case StepWalk:
		return "/walk"
	case StepReview:
		return "/review"
	}
	return "/"
}

func (s *Server) paired() bool {
	if s.pair == nil {
		return false
	}
	return s.pair.Link() != nil
}

type stepView struct {
	Title, State, StateText, Href string
}

// bar is the four steps with their state, for the top of the flow pages.
func (s *Server) bar() []stepView {
	cur := s.flow.Current()
	var out []stepView
	for _, st := range Steps {
		v := stepView{Title: st.Title(), Href: stepHref(st)} // R-WEB-67: every step opens at any time; the review is the one exit
		switch {
		case s.flow.Done(st) && s.flow.Skipped() && (st == StepImport || st == StepWalk):
			v.State, v.StateText = "done", "skipped"
		case s.flow.Done(st):
			v.State, v.StateText = "done", "done"
		case st == cur:
			v.State, v.StateText = "now", "this is the next step"
		default:
			v.State, v.StateText = "later", "later"
		}
		out = append(out, v)
	}
	return out
}

type expectView struct {
	Title string
	Lines []string
}

func (s *Server) expect(st Step) expectView {
	return expectView{Title: st.Title(), Lines: Expectation(st, s.paired()).Lines()}
}

// gateRefuse answers 409 with the page that names what has to happen first and why (a back or skip that cannot be done, the walk's own order).
func (s *Server) gateRefuse(w http.ResponseWriter, want, next, href, why string) {
	if sw, ok := w.(*statusWriter); ok {
		sw.reason = "flow: " + why
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusConflict)
	_ = execPage(w, "flowgate", map[string]any{"Want": want, "Next": next, "Href": href, "Why": why}, nil)
}

// flowRoutes registers the pages of the flow.
func (s *Server) flowRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /flow", s.guard(s.getFlow))
	mux.HandleFunc("POST /flow/back", s.guard(s.postFlowBack))
	mux.HandleFunc("POST /flow/skip", s.guard(s.postFlowSkip))
	mux.HandleFunc("POST /flow/conflicts", s.guard(s.postFlowConflicts))
	mux.HandleFunc("GET /walk", s.guard(s.getWalk))
	mux.HandleFunc("POST /walk/answer", s.guard(s.postWalkAnswer))
	mux.HandleFunc("POST /walk/finish", s.guard(s.postWalkFinish))
	mux.HandleFunc("GET /review", s.guard(s.getReview))
	mux.HandleFunc("POST /review/save", s.guard(s.postReviewSave))
	mux.HandleFunc("POST /review/apply", s.guard(s.postReviewApply))       // R-WEB-73
	mux.HandleFunc("POST /review/confirm", s.guard(s.postReviewConfirm))   // R-WEB-73
	mux.HandleFunc("POST /review/secret", s.guard(s.postReviewSecret))     // Q-SEC-8, R-WEB-71
	mux.HandleFunc("POST /review/rollback", s.guard(s.postReviewRollback)) // R-WEB-73
	mux.HandleFunc("POST /flow/override", s.guard(s.postOverride))
	s.tfuiRoutes(mux) // R-WEB-62, R-WEB-61
}

// ---- step 1: the device

// deviceDone is called with the drafts of a valid form: step 1 is complete. When an import is held, it is checked against the new device: the conflicts are
// listed and have to be answered, and the values the admin did not touch follow the device (R-WEB-46).
func (s *Server) deviceDone(b0, b1 []byte) string {
	if why := HALinkMissing(b0, b1); why != "" { // R-WEB-47: step 1 does not complete for a pair without an HA link
		s.opt.Activity.Event("http-refused", "route", "/draft", "status", "422", "why", "pair without an HA link")
		return why
	}
	s.mu.Lock()
	oldDev, oldPeer := s.device, s.deviceB
	s.device, s.deviceB = string(b0), string(b1)
	imp, impPeer := s.importRaw, s.importRawPeer
	free := s.flowFree
	s.mu.Unlock()
	if imp == "" {
		if !free { // no import: the draft is the file
			s.mu.Lock()
			s.edit.YAML, s.edit.YAMLConv, s.edit.Peer, s.edit.PeerConv = s.device, s.device, s.deviceB, s.deviceB
			s.mu.Unlock()
		}
		s.flow.Complete(StepDevice)
		return ""
	}
	cs := Revalidate(s.device, imp)
	var pc []Conflict
	if impPeer != "" && s.deviceB != "" {
		pc = peerConflicts(Revalidate(s.deviceB, impPeer))
	}
	s.mu.Lock()
	if oldDev != "" {
		if t, err := ApplyDevice(s.edit.YAML, oldDev, s.device); err == nil {
			s.edit.YAML = t
		}
	}
	if oldPeer != "" && s.deviceB != "" {
		if t, err := ApplyDevice(s.edit.Peer, oldPeer, s.deviceB); err == nil {
			s.edit.Peer = t
		}
	}
	s.mu.Unlock()
	s.flow.Complete(StepDevice) // the steps after it come back only when nothing conflicts
	s.flow.SetConflicts(append(cs, pc...))
	s.opt.Activity.FlowAnswers(s.flow.Answers())
	return ""
}

func peerConflicts(cs []Conflict) []Conflict {
	for i := range cs {
		cs[i].Peer, cs[i].ID = true, "peer."+cs[i].ID
	}
	return cs
}

// ---- the flow page

type flowPage struct {
	Bar       []stepView
	Expect    expectView
	Conflicts []Conflict
	Skipped   bool
	CanSkip   bool
	Back      []stepView
	Paired    bool
}

func (s *Server) getFlow(w http.ResponseWriter, r *http.Request) {
	st := s.flow.Current()
	if q, ok := ParseStep(r.URL.Query().Get("step")); ok {
		st = q
	}
	p := flowPage{Bar: s.bar(), Expect: s.expect(st), Conflicts: s.flow.Conflicts(), Skipped: s.flow.Skipped(), Paired: s.paired()}
	p.CanSkip = s.flow.Done(StepDevice) && !s.flow.Skipped() && s.importRaw == ""
	for _, x := range Steps {
		if x.N() < s.flow.Current().N() {
			p.Back = append(p.Back, stepView{Title: x.Title(), Href: string(x)})
		}
	}
	s.render(w, "flow", p)
}

func (s *Server) postFlowBack(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/flow", "Back to the steps") {
		return
	}
	to, ok := ParseStep(r.PostForm.Get("to"))
	if !ok {
		s.refuse(w, http.StatusBadRequest, "That is not one of the four steps (device, import, walk, review).", "Nothing was changed. Choose a step on the page.", "/flow", "Back to the steps")
		return
	}
	if err := s.flow.Back(to); err != nil {
		s.gateRefuse(w, to.Title(), s.flow.Current().Title(), stepHref(s.flow.Current()), err.Error()+".")
		return
	}
	s.opt.Activity.Event("flow-back", "to", string(to))
	http.Redirect(w, r, "/flow", http.StatusSeeOther)
}

// postFlowSkip is the explicit skip of steps 2 and 3 for a box with no export (R-WEB-46).
func (s *Server) postFlowSkip(w http.ResponseWriter, r *http.Request) {
	if err := s.flow.Skip(); err != nil {
		s.gateRefuse(w, "Skip steps 2 and 3", StepDevice.Title(), stepHref(StepDevice), err.Error()+".")
		return
	}
	s.mu.Lock()
	if s.importRaw == "" {
		s.edit.YAML, s.edit.YAMLConv, s.edit.Peer, s.edit.PeerConv = s.device, s.device, s.deviceB, s.deviceB
	}
	s.mu.Unlock()
	s.opt.Activity.Event("flow-skip", "steps", "import,walk")
	http.Redirect(w, r, "/flow", http.StatusSeeOther)
}

// postFlowConflicts answers conflicts between the device and the import: each choice is device or import (R-WEB-48). The chosen value goes into the file.
func (s *Server) postFlowConflicts(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/flow", "Back to the steps") {
		return
	}
	known := map[string]Conflict{}
	for _, c := range s.flow.Conflicts() {
		known[c.ID] = c
	}
	type pick struct {
		c      Conflict
		choice string
	}
	var picks []pick
	for k, v := range r.PostForm {
		if !strings.HasPrefix(k, "c.") || len(v) == 0 {
			continue
		}
		c, ok := known[strings.TrimPrefix(k, "c.")]
		if !ok || (v[0] != "device" && v[0] != "import") {
			s.refuse(w, http.StatusBadRequest, "A choice has to be device or import, for a value that is listed.", "Nothing was changed. Choose on the page and send it again.", "/flow", "Back to the steps")
			return
		}
		picks = append(picks, pick{c, v[0]})
	}
	for _, p := range picks {
		val := p.c.Device
		if p.choice == "import" {
			val = p.c.Import
		}
		s.mu.Lock()
		text := &s.edit.YAML
		if p.c.Peer {
			text = &s.edit.Peer
		}
		if t, err := setLeaf(*text, p.c.Path, val); err == nil {
			*text = t
		}
		s.mu.Unlock()
		_ = s.flow.Resolve(p.c.ID, p.choice)
		s.opt.Activity.Event("flow-conflict", "path", p.c.Path, "choice", p.choice)
	}
	http.Redirect(w, r, "/flow", http.StatusSeeOther)
}

// ---- step 2: the import, mapped onto the device

// importLoaded is called with the converted files the import page posted: they are mapped onto the device of step 1 (R-WEB-48). It returns the texts the
// editor holds. Without a device (the gate is open for single-route tests) the import is taken as it is.
func (s *Server) importLoaded(yamlText, peerText string) (mine, peer string) {
	s.mu.Lock()
	same := s.importRaw == yamlText && s.importRawPeer == peerText && yamlText != ""
	dev, devB := s.device, s.deviceB
	s.importRaw, s.importRawPeer = yamlText, peerText
	s.mu.Unlock()
	mine, peer = yamlText, peerText
	var cs []Conflict
	if dev != "" {
		if m, c, _, err := MergeImport(dev, yamlText, nil); err == nil {
			mine, cs = m, c
		}
	}
	if devB != "" && peerText != "" {
		if m, c, _, err := MergeImport(devB, peerText, nil); err == nil {
			peer = m
			cs = append(cs, peerConflicts(c)...)
		}
	}
	if !same {
		s.flow.ResetWalk()
	}
	s.flow.Complete(StepImport)
	s.flow.SetConflicts(cs)
	s.opt.Activity.Event("flow-import", "conflicts", itoa(len(cs)))
	return mine, peer
}

func itoa(n int) string { return strconv.Itoa(n) }

// ---- step 3: the walk

// walkItem is one line of the migration report.
type walkItem struct {
	Level, Area, Text string
	Walk              WalkArea
}

// reportItems reads the migrator's report (`- **area**: text` under `## To review or fill in`, `## Not migrated`, `## Mapped`).
func reportItems(report string) []walkItem {
	var out []walkItem
	level := ""
	for _, l := range strings.Split(report, "\n") {
		switch {
		case strings.HasPrefix(l, "## To review"):
			level = "to review"
		case strings.HasPrefix(l, "## Not migrated"):
			level = "not migrated"
		case strings.HasPrefix(l, "## Mapped"):
			level = "mapped"
		case strings.HasPrefix(l, "- **") && level != "":
			rest := strings.TrimPrefix(l, "- **")
			area, text, ok := strings.Cut(rest, "**: ")
			if !ok {
				continue
			}
			out = append(out, walkItem{Level: level, Area: area, Text: text, Walk: areaOfReport(area)})
		}
	}
	return out
}

// areaOfReport puts a report area on a walk area.
func areaOfReport(a string) WalkArea {
	a = strings.ToLower(a)
	has := func(p ...string) bool {
		for _, x := range p {
			if strings.HasPrefix(a, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has("dhcp"):
		return AreaDHCP
	case has("dns"):
		return AreaDNS
	case has("firewall", "filter", "port forward", "nat"):
		return AreaFirewall
	case has("static route"):
		return AreaRoutes
	case has("bgp", "vpn", "gif", "tunnel", "ipsec", "openvpn", "wireguard", "he "):
		return AreaRouting
	case has("interface", "lan", "wan", "zone", "mac", "ha", "system", "vip", "carp"):
		return AreaInterfaces
	}
	return AreaOther
}

// areaKeys are the top-level sections of gateway.yml an area shows.
func areaKeys(a WalkArea) func(string) bool {
	set := func(keys ...string) func(string) bool {
		return func(k string) bool {
			for _, x := range keys {
				if x == k {
					return true
				}
			}
			return false
		}
	}
	switch a {
	case AreaInterfaces:
		return set("hostname", "links", "wan", "lan", "ha")
	case AreaDHCP:
		return set("lan")
	case AreaDNS:
		return set("dns")
	case AreaFirewall:
		return set("firewall")
	case AreaRoutes:
		return set("routes")
	case AreaRouting:
		return set("bird", "vpn")
	}
	named := set("hostname", "links", "wan", "lan", "ha", "dns", "firewall", "routes", "bird", "vpn")
	return func(k string) bool { return !named(k) }
}

type walkPage struct {
	Bar          []stepView
	Expect       expectView
	Area         WalkArea
	N, Total     int
	Title        string
	Prev, Cur    Answer
	Lines        []walkItem
	Sections     template.HTML
	PeerSections template.HTML
	Paired       bool
	PeerName     string
	Notes        []string
	Done         bool
	Answers      []walkAnswer
	Deferred     int
	Checks       *checksView // the findings of R-WEB-51 for the areas they belong to
}

type walkAnswer struct {
	N            int
	Area, Title  string
	Answer, Prev string
	Href         string
}

func (s *Server) walkPage(a WalkArea) walkPage {
	s.mu.Lock()
	st := s.edit
	s.mu.Unlock()
	p := walkPage{Bar: s.bar(), Expect: s.expect(StepWalk), Area: a, N: a.N(), Total: len(WalkAreas), Title: a.Title(), Paired: s.paired()}
	p.Prev, p.Cur = s.flow.PreviousAnswer(a), s.flow.Answer(a)
	for _, it := range reportItems(st.Report) {
		if it.Walk == a || a == AreaOther && it.Level == "not migrated" {
			p.Lines = append(p.Lines, it)
		}
	}
	msgs := Validate([]byte(st.YAML))
	p.Sections = sectionsHTMLOnly(st.YAML, fileMine, msgs, areaKeys(a))
	if a == AreaDHCP || a == AreaRoutes || a == AreaRouting {
		p.Checks = s.checksView("/walk?area=" + string(a))
	}
	if p.Paired && st.Peer != "" {
		p.PeerName = s.pair.Link().Info.Name
		p.PeerSections = sectionsHTMLOnly(st.Peer, filePeer, Validate([]byte(st.Peer)), areaKeys(a))
	}
	return p
}

func (s *Server) getWalk(w http.ResponseWriter, r *http.Request) {
	next := s.flow.NextArea()
	a := next
	if q, ok := ParseArea(r.URL.Query().Get("area")); ok { // R-WEB-67: any area, in any order
		a = q
	}
	if a == "" {
		s.render(w, "walk", s.walkSummary())
		return
	}
	s.render(w, "walk", s.walkPage(a))
}

func (s *Server) walkSummary() walkPage {
	p := walkPage{Bar: s.bar(), Expect: s.expect(StepWalk), Done: true, Total: len(WalkAreas), Paired: s.paired()}
	for _, a := range WalkAreas {
		ans := s.flow.Answer(a)
		if ans == AnswerDeferred {
			p.Deferred++
		}
		p.Answers = append(p.Answers, walkAnswer{N: a.N(), Area: string(a), Title: a.Title(), Answer: string(ans), Href: "/walk?area=" + string(a)})
	}
	return p
}

func (s *Server) postWalkAnswer(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/walk", "Back to the walk") {
		return
	}
	a, ok := ParseArea(r.PostForm.Get("area"))
	ans := Answer(r.PostForm.Get("answer"))
	if !ok || (ans != AnswerAccepted && ans != AnswerChanged && ans != AnswerDeferred) {
		s.refuse(w, http.StatusBadRequest, "The page did not say which area, or whether it is accepted, changed or marked for later.", "Nothing was changed. Choose one of the three buttons on the area's page.", "/walk", "Back to the walk")
		return
	}
	if ans == AnswerChanged {
		s.mu.Lock()
		st := s.edit
		s.mu.Unlock()
		var notes []string
		mine, n := applySections(st.YAML, r.PostForm, fileMine)
		notes = append(notes, n...)
		peer := st.Peer
		if peer != "" {
			var pn []string
			peer, pn = applySections(peer, r.PostForm, filePeer)
			for _, m := range pn {
				notes = append(notes, "peer: "+m)
			}
		}
		if len(notes) > 0 {
			p := s.walkPage(a)
			p.Notes = notes
			s.render(w, "walk", p)
			return
		}
		s.mu.Lock()
		s.edit.YAML, s.edit.Peer = mine, peer
		s.mu.Unlock()
	}
	if err := s.flow.SetAnswer(a, ans); err != nil {
		s.refuse(w, http.StatusBadRequest, err.Error()+".", "Nothing was changed.", "/walk", "Back to the walk")
		return
	}
	s.opt.Activity.Event("walk-answer", "area", string(a), "answer", string(ans))
	s.opt.Activity.FlowAnswers(s.flow.Answers())
	http.Redirect(w, r, "/walk", http.StatusSeeOther)
}

func (s *Server) postWalkFinish(w http.ResponseWriter, r *http.Request) {
	if next := s.flow.NextArea(); next != "" {
		s.gateRefuse(w, "Finish the walk", "Step 3 (area "+itoa(next.N())+", "+next.Title()+")", "/walk",
			"Area "+itoa(next.N())+" ("+next.Title()+") has not been visited: every area is accepted, changed or marked for later first.")
		return
	}
	s.flow.Complete(StepWalk)
	http.Redirect(w, r, "/review", http.StatusSeeOther)
}

// ---- step 4: the overall review

type reviewFile struct {
	Name, YAML, Diff string
	HasConv          bool
	Messages         []string
	Valid            bool
	Policies         []policyRow
}

// policyRow is one line of the zone matrix: who may start connections to whom.
type policyRow struct{ From, To, Policy string }

type reviewPage struct {
	Bar         []stepView
	Expect      expectView
	Files       []reviewFile
	Secrets     []MissingSecret
	States      []SecretState // R-WEB-71: on the device, each secret set or not
	Script      string        // R-WEB-71: on the workstation, the ssh script
	Workstation bool
	NotCarried  []walkItem
	Deferred    []string
	Skipped     bool
	Saved       string
	Draft       bool
	Messages    []string
	Paired      bool
	Checks      *checksView // R-WEB-51
	// R-WEB-73: the page may apply (provisioning with the apply credential); Pending is the apply that waits for its confirm
	CanApply bool
	Pending  *applyPending
	Applied  []string // what the daemon said: its warnings, the confirm, the rollback
}

// zonePolicies is the zone matrix of a valid file: for each LAN zone what it may start towards the WAN, the box and every other zone, and what the WAN may
// start towards the box. It is read from the resolved model, as the validator's own matrix is (R-VAL-12).
func zonePolicies(text string) []policyRow {
	doc, err := config.Parse([]byte(text))
	if err != nil {
		return nil
	}
	m, err := model.Resolve(doc)
	if err != nil {
		return nil
	}
	var out []policyRow
	for _, a := range m.Lans {
		wan := "deny"
		if (a.ToWan != nil && *a.ToWan) || (a.ToWan == nil && m.Firewall.LanToWan) {
			wan = "allow"
		}
		out = append(out, policyRow{a.Zone, "wan", wan})
		svc := m.Firewall.LanToLocal
		if a.ToLocal != nil {
			svc = a.ToLocal
		}
		out = append(out, policyRow{a.Zone, "this firewall", "allow " + strings.Join(svc, ", ")})
		for _, b := range m.Lans {
			if a.Zone == b.Zone {
				continue
			}
			act := m.Firewall.BetweenZones + " (default)"
			for _, r := range m.Firewall.Zones {
				if r.Src == a.Zone && r.Dst == b.Zone {
					act = r.Action
				}
			}
			out = append(out, policyRow{a.Zone, b.Zone, act})
		}
	}
	out = append(out, policyRow{"wan", "this firewall", "allow " + strings.Join(m.Firewall.WanToLocal, ", ")})
	return out
}

func (s *Server) reviewPage() reviewPage {
	s.mu.Lock()
	st := s.edit
	s.mu.Unlock()
	p := reviewPage{Bar: s.bar(), Expect: s.expect(StepReview), Paired: s.paired(), Skipped: s.importRaw == ""}
	mk := func(name, text, conv string) reviewFile {
		f := reviewFile{Name: name, YAML: text, HasConv: conv != "", Diff: lineDiff(conv, text, 2)}
		f.Messages = Validate([]byte(text))
		f.Valid = len(f.Messages) == 0 && strings.TrimSpace(text) != ""
		if strings.TrimSpace(text) == "" {
			f.Messages = []string{"gateway.yml is empty"}
		}
		if f.Valid {
			f.Policies = zonePolicies(text)
		}
		return f
	}
	p.Files = append(p.Files, mk("gateway.yml"+map[bool]string{true: " for this firewall"}[p.Paired], st.YAML, st.YAMLConv))
	if p.Paired && st.Peer != "" {
		p.Files = append(p.Files, mk("gateway.yml for "+s.pair.Link().Info.Name, st.Peer, st.PeerConv))
	}
	p.Workstation = s.opt.Workstation
	p.CanApply = s.canApply() && !p.Workstation
	s.mu.Lock()
	p.Pending = s.pending
	s.mu.Unlock()
	var texts [][]byte
	var hosts []string
	for i, f := range p.Files {
		if !f.Valid {
			continue
		}
		if p.Workstation { // R-WEB-71: nothing on this machine is the node's; the script sets them there
			texts = append(texts, []byte(f.YAML))
			hosts = append(hosts, tfNodeName(f.YAML, "node-"+strconv.Itoa(i+1)))
			continue
		}
		if miss, err := MissingSecrets([]byte(f.YAML), ""); err == nil {
			p.Secrets = append(p.Secrets, miss...)
		}
		if i == 0 { // the states are this machine's: the peer's file is the peer's
			if st, err := SecretStates([]byte(f.YAML), ""); err == nil {
				p.States = st
			}
		}
	}
	if p.Workstation {
		p.Script = SecretScript(texts, hosts)
	}
	for _, it := range reportItems(st.Report) {
		if it.Level == "not migrated" {
			p.NotCarried = append(p.NotCarried, it)
		}
	}
	for _, a := range WalkAreas {
		if s.flow.Answer(a) == AnswerDeferred {
			p.Deferred = append(p.Deferred, a.Title())
		}
	}
	p.Checks = s.checksView("/review")
	return p
}

func (s *Server) getReview(w http.ResponseWriter, r *http.Request) {
	s.render(w, "review", s.reviewPage())
}

// postReviewSave is the ending of the review: save and install writes the draft and tells the console (which offers the install and the takeover, R-WEB-33);
// draft only writes the file and leaves the run going. Only a valid file is written (R-WEB-32).
// refusals adds to p every reason an ending is refused (what says the action that did not happen: "saved", "applied"): no draft, an invalid file, a red
// box (R-WEB-67), a refusing check not overridden (R-WEB-51). Every ending of the review, the save, the Terraform plan aside, and the apply (R-WEB-73), asks it.
func (s *Server) refusals(p *reviewPage, what string) {
	if strings.TrimSpace(s.draftText()) == "" { // R-WEB-67: every page opens at any time, so the review can be reached with nothing to save
		p.Messages = append(p.Messages, "There is no draft yet: fill in the device (the first step) or import an export; nothing was "+what+".")
	}
	for _, f := range p.Files {
		if !f.Valid {
			p.Messages = append(p.Messages, "Not valid yet: "+f.Name+" has problems (listed below); nothing was "+what+".")
		}
	}
	for _, b := range s.boxes() { // R-WEB-67: the review is the single exit and refuses while any box is red
		if b.Colour == Red {
			p.Messages = append(p.Messages, "Not ready: the "+b.Name+" box is red ("+b.Reason+"); open it on the right.")
		}
	}
	for _, f := range Blocking(p.Checks.All, s.flow.Overridden) { // R-WEB-51: a refusing check blocks the ending unless it is overridden
		p.Messages = append(p.Messages, "Refused ("+f.Kind+"): "+f.Text()+" Tick the override "+f.Kind+" to go on anyway.")
	}
}

func (s *Server) postReviewSave(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/review", "Back to the review") {
		return
	}
	ending := r.PostForm.Get("ending")
	if ending != "install" && ending != "draft" {
		s.refuse(w, http.StatusBadRequest, "The page did not say which ending: save and install, or draft only.", "Nothing was changed. Choose one of the buttons on the review.", "/review", "Back to the review")
		return
	}
	p := s.reviewPage()
	s.refusals(&p, "saved")
	if len(p.Messages) > 0 {
		s.render(w, "review", p)
		return
	}
	s.mu.Lock()
	st := s.edit
	s.mu.Unlock()
	var path string
	var err error
	if ending == "install" {
		if p.Paired && strings.TrimSpace(st.Peer) != "" {
			resp, perr := s.sendPeer([]byte(st.Peer))
			if perr != nil {
				p.Messages = append(p.Messages, s.pair.Link().Info.Name+" did not take its file: "+perr.Error())
				for _, m := range resp.Messages {
					p.Messages = append(p.Messages, s.pair.Link().Info.Name+": "+m)
				}
				s.render(w, "review", p)
				return
			}
		}
		path, err = s.writeDraft([]byte(st.YAML))
	} else {
		path = filepath.Join(s.opt.OutDir, "gateway.yml")
		if err = writeNew(path, []byte(st.YAML)); err == nil {
			s.opt.Activity.Event("draft-saved", "path", path, "by", "self", "ending", "draft-only")
			s.opt.Activity.Step(StepDraftSaved, path)
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			p.Messages = append(p.Messages, "could not save: "+err.Error()+" (the output folder is not writable by this user)")
		} else {
			p.Messages = append(p.Messages, "could not save: "+err.Error())
		}
		s.render(w, "review", p)
		return
	}
	s.flow.Complete(StepReview)
	p.Saved, p.Draft = path, ending == "draft"
	s.render(w, "review", p)
}

const flowTmpl = `
{{define "expect"}}<section class="card expect"><h3>{{.Title}}: what to expect</h3><ul>{{range .Lines}}<li>{{.}}</li>{{end}}</ul></section>{{end}}

{{define "flowbar"}}<ol class="flowbar" aria-label="The four steps">{{range .}}<li class="{{.State}}"><b>{{.Title}}</b> <span class="mut">{{.StateText}}</span>{{if .Href}} <a href="{{.Href}}">open</a>{{end}}</li>{{end}}</ol>{{end}}

{{define "flowgate"}}{{template "head"}}
<section>
<h2>Not yet: {{.Want}}</h2>
<p class="bad">{{.Why}}</p>
<p>The next thing to do is <b>{{.Next}}</b>: <a href="{{.Href}}">go there</a>. <a href="/flow">See all four steps</a>.</p>
<p>Nothing was changed.</p>
</section>
{{template "foot"}}{{end}}

{{define "flow"}}{{template "head"}}
{{template "boxcol" boxes}}
<section>
<h2>The four steps</h2>
{{template "flowbar" .Bar}}
{{if .Skipped}}<p class="ok">Steps 2 and 3 were skipped: there is no export, so the flow goes from the device to the review.</p>{{end}}
{{if .Conflicts}}<h3>The device and the import differ</h3>
<p>The import never replaces a value of step 1 by itself. Each value below is kept as the device has it until you choose.</p>
<form method="post" action="/flow/conflicts">
<table class="conf"><thead><tr><th>What</th><th>Key</th><th>Device (step 1)</th><th>Import (step 2)</th><th>Keep</th></tr></thead><tbody>
{{range .Conflicts}}<tr><td>{{.Kind}}{{if .Peer}} (the other node){{end}}</td><td><code>{{.Path}}</code></td><td><code>{{.Device}}</code></td><td><code>{{.Import}}</code></td>
<td><label><input type="radio" name="c.{{.ID}}" value="device"{{if eq .Choice "device"}} checked{{end}}> the device</label> <label><input type="radio" name="c.{{.ID}}" value="import"{{if eq .Choice "import"}} checked{{end}}> the import</label></td></tr>{{end}}
</tbody></table>
<p><button type="submit" class="p">Answer</button></p>
</form>{{end}}
{{template "expect" .Expect}}
<div class="flowact">
{{range .Back}}<form method="post" action="/flow/back" class="inl"><input type="hidden" name="to" value="{{.Href}}"><button type="submit">Go back to {{.Title}}</button></form>{{end}}
{{if .CanSkip}}<form method="post" action="/flow/skip" class="inl"><button type="submit">There is no export: skip steps 2 and 3</button></form>{{end}}
</div>
</section>
{{template "foot"}}{{end}}

{{define "walk"}}{{template "head"}}
{{template "boxcol" boxes}}
<section>
{{template "flowbar" .Bar}}
{{if .Done}}<h2>Step 3 · every area has been visited</h2>
<table><thead><tr><th>Area</th><th>Your answer</th><th></th></tr></thead><tbody>
{{range .Answers}}<tr><td>{{.N}} · {{.Title}}</td><td>{{.Answer}}</td><td><a href="{{.Href}}">look again</a></td></tr>{{end}}
</tbody></table>
{{if .Deferred}}<p class="mut">{{.Deferred}} area(s) are marked for later: they stay in the file as proposed and are listed in the review.</p>{{end}}
<form method="post" action="/walk/finish"><button type="submit" class="p">Finish the walk and go to the review</button></form>
{{else}}
<h2>Step 3 · Area {{.N}} of {{.Total}}: {{.Title}}</h2>
{{if .Prev}}<p class="mut">last time you chose: {{.Prev}}</p>{{end}}
{{if .Cur}}<p class="mut">You answered this area: {{.Cur}}. You can change the answer.</p>{{end}}
{{range .Notes}}<p class="bad">{{.}}</p>{{end}}
{{if .Checks}}{{template "checks" .Checks}}{{end}}
<h3>The old value (what the export said)</h3>
<ul>{{range .Lines}}<li><b>{{.Level}}</b> {{.Area}}: {{.Text}}</li>{{else}}<li class="mut">The report has no line for this area.</li>{{end}}</ul>
<h3>Why this value</h3>
<p class="mut">The reason is the migrator's line above; a value with no line was mapped without a question.</p>
<h3>Proposed dmzd value</h3>
<form method="post" action="/walk/answer">
<input type="hidden" name="area" value="{{.Area}}">
<div class="secs">{{.Sections}}</div>
{{if .PeerSections}}<h3>For {{.PeerName}}</h3><div class="secs">{{.PeerSections}}</div>{{end}}
<p><button type="submit" name="answer" value="accepted" class="p">Accept</button>
<button type="submit" name="answer" value="changed">Use my changes</button>
<button type="submit" name="answer" value="deferred">Mark for later</button></p>
</form>
{{end}}
{{template "expect" .Expect}}
<p><a href="/flow">The four steps</a></p>
</section>
{{template "foot"}}{{end}}

{{define "review"}}{{template "headw"}}
{{template "boxcol" boxes}}
<section>
{{template "flowbar" .Bar}}
<h2>Step 4 · Overall review</h2>
{{if .Skipped}}<p class="ok">Steps 2 and 3 were skipped: there is no export, so this is the file of step 1.</p>{{end}}
{{if .Saved}}<p class="ok">{{if .Draft}}Draft saved at <code>{{.Saved}}</code>. Nothing was installed.{{else}}Saved at <code>{{.Saved}}</code>. Back on the console, confirm whether to install it and take the machine over.{{end}}</p>{{end}}
{{range .Messages}}<p class="bad">{{.}}</p>{{end}}
{{template "checks" .Checks}}
{{if .Deferred}}<p class="mut">Marked for later in the walk: {{range $i, $a := .Deferred}}{{if $i}}, {{end}}{{$a}}{{end}}.</p>{{end}}
{{range .Files}}
<h3>{{.Name}}</h3>
<h4>Validator</h4>
{{if .Valid}}<p class="ok">Valid: the validator finds nothing wrong.</p>{{else}}<p class="bad">Not valid yet:</p><ul>{{range .Messages}}<li>{{.}}</li>{{end}}</ul>{{end}}
<details open><summary>The whole file</summary><pre>{{.YAML}}</pre></details>
{{if .HasConv}}<details class="diffv"{{if .Diff}} open{{end}}><summary>Changes against the converted file</summary>
{{if .Diff}}<pre class="diff">{{.Diff}}</pre>{{else}}<p class="mut">No changes: the file is as converted.</p>{{end}}</details>{{end}}
{{if .Policies}}<h4>Zone policies</h4>
<table><thead><tr><th>From</th><th>To</th><th>Policy</th></tr></thead><tbody>{{range .Policies}}<tr><td>{{.From}}</td><td>{{.To}}</td><td>{{.Policy}}</td></tr>{{end}}</tbody></table>{{end}}
{{end}}
<h3>Secrets</h3>
{{if .Workstation}}{{if .Script}}<p>Nothing secret is stored here. The script below sets each secret on the node over ssh; each prompts there, without echo.</p>
<details class="secscript"><summary>Show the script that sets the secrets</summary><pre>{{.Script}}</pre></details>
{{else}}<p class="mut">The configuration names no secret file.</p>{{end}}
{{else}}{{if .States}}<table><thead><tr><th>Secret file</th><th>For</th><th>State</th>{{if $.CanApply}}<th>Set it here</th>{{end}}</tr></thead><tbody>{{range .States}}<tr><td><code>{{.Path}}</code></td><td>{{.Purpose}}</td><td class="{{if eq .State "set"}}ok{{else}}bad{{end}}">{{.State}}</td>{{if $.CanApply}}<td>{{if ne .State "set"}}<form method="post" action="/review/secret" class="inl" autocomplete="off"><input type="hidden" name="key" value="{{.Key}}"><input type="password" name="value" autocomplete="new-password" aria-label="value of {{.Path}}"> <button type="submit">Set</button></form>{{end}}</td>{{end}}</tr>{{end}}</tbody></table>
{{if $.CanApply}}<p class="mut">A value set here goes straight to the daemon, which writes the file; this page keeps nothing. The daemon knows a secret once the configuration that names it is applied and confirmed.</p>{{end}}{{end}}
{{if .Secrets}}<p>The value never passes through this page. After <b>Save and install</b> the console offers to set each one through sudo, or run it yourself in a terminal:</p>
<ul>{{range .Secrets}}<li><code>{{.Command}}</code> <span class="mut">({{.Purpose}})</span></li>{{end}}</ul>
{{else if not .States}}<p class="mut">The configuration names no secret file.</p>{{end}}{{end}}
<h3>Not carried over</h3>
{{if .NotCarried}}<ul>{{range .NotCarried}}<li>{{.Area}}: {{.Text}}</li>{{end}}</ul>{{else}}<p class="mut">The report lists nothing that was not migrated.</p>{{end}}
{{range .Applied}}<p class="ok">{{.}}</p>{{end}}
{{if .Pending}}<section class="card"><h3>Waiting for your confirm</h3><p>The configuration is applied on this box. It rolls back by itself at <b>{{.Pending.Deadline.Format "15:04:05 MST"}}</b> unless you confirm it.</p>
<div class="flowact"><form method="post" action="/review/confirm" class="inl"><button type="submit" class="p">Confirm</button></form>
<form method="post" action="/review/rollback" class="inl"><button type="submit">Roll back now</button></form></div></section>{{end}}
<h3>Choose the ending</h3>
<div class="flowact">
{{if and .CanApply (not .Pending)}}<form method="post" action="/review/apply" class="inl"><button type="submit" class="p">Apply on this box</button> <span class="mut">the daemon applies it under its rollback window; you confirm here</span></form>{{end}}
<form method="post" action="/review/save" class="inl"><input type="hidden" name="ending" value="install"><button type="submit" class="p">Save and install</button></form>
<form method="post" action="/review/save" class="inl"><input type="hidden" name="ending" value="draft"><button type="submit">Draft only</button></form>
<form method="post" action="/review/terraform" class="inl"><button type="submit">Write a Terraform plan</button> <span class="mut">files only: webbs never runs terraform</span></form>
</div>
{{template "bootstrapend" .}}
{{template "delivery"}}
{{template "expect" .Expect}}
<p><a href="/flow">The four steps</a></p>
</section>
{{template "footw"}}{{end}}`

const checksTmpl = `
{{define "checks"}}{{if .All}}<section class="card checks"><h3>Checks</h3>
{{range .All}}<p class="{{if .Warning}}mut{{else}}bad{{end}}"><b>{{if .Warning}}Warning{{else}}Refused{{end}} ({{.Kind}})</b> {{.Text}}</p>{{end}}
{{if .Kinds}}<form method="post" action="/flow/override"><input type="hidden" name="back" value="{{.Back}}">
{{range .Kinds}}<label><input type="checkbox" name="override" value="{{.Name}}"{{if .On}} checked{{end}}> override: {{.Name}}</label> {{end}}
<button type="submit">Set the overrides</button></form>{{end}}
{{if .Used}}<p class="mut">Overridden by you: {{range $i, $k := .Used}}{{if $i}}, {{end}}{{$k}}{{end}}. Each is logged.</p>{{end}}
</section>{{end}}{{end}}
`

const flowCSS = `
/* the enforced flow (R-WEB-46): the four steps as columns on one ink rule; the step to do now is the yellow one */
ol.flowbar { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0; list-style: none; margin: 0 0 var(--space-6); padding: 0; border-top: var(--stroke-bold) solid var(--dz-ink); }
ol.flowbar li { display: flex; flex-direction: column; gap: var(--space-1); margin: 0; padding: var(--space-3) var(--space-4) var(--space-4); border-left: var(--stroke-hair) solid var(--dz-rule); }
ol.flowbar li:first-child { border-left: 0; }
ol.flowbar li b { font-size: 13px; line-height: 16px; letter-spacing: 0.06em; text-transform: uppercase; }
ol.flowbar li .mut { font-size: 13px; line-height: 18px; }
ol.flowbar li a { font-size: 13px; }
ol.flowbar li.now { background: var(--dz-signal); color: var(--dz-on-signal); border-left-color: transparent; }
ol.flowbar li.now .mut, ol.flowbar li.now a { color: var(--dz-on-signal); }
ol.flowbar li.done b::before { content: ""; display: inline-block; width: 8px; height: 8px; margin-right: var(--space-2); background: var(--dz-go); vertical-align: 1px; }
.expect ul { margin: var(--space-1) 0 0; }
.flowact { display: flex; flex-wrap: wrap; gap: var(--space-3); margin-top: var(--space-5); }
.flowact form.inl, .flowact span.inl { display: inline-block; margin: 0; }
table.conf td, table.conf th { font-size: 13px; }
table.conf label { display: inline-flex; align-items: center; margin: 0 var(--space-3) 0 0; }
`
