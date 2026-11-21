// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// The enforced flow (R-WEB-46, Q-WEB-6, Q-WEB-9): four steps in a fixed order, shared by the page and the console client. This file holds the state machine and
// the texts; it knows nothing of HTTP. A later agent's console and workstation mode call the same API:
//
//	f := NewFlow()
//	ok, next, why := f.Allowed(StepImport)   // may this step be shown now? else: which step is next and why
//	f.Complete(StepDevice)                   // a step is done
//	f.Back(StepDevice)                       // the admin goes back; what was done after it is kept and comes back when it still holds
//	Revalidate(device, convertedImport)      // the conflicts of an import against a (new) device
//	Expectation(step, paired).Lines()        // the one text of what a step asks, changes, does next, and how to go back (R-WEB-54)

// Step is one of the four steps.
type Step string

const (
	StepDevice Step = "device"
	StepImport Step = "import"
	StepWalk   Step = "walk"
	StepReview Step = "review"
)

// Steps in the order they are walked.
var Steps = []Step{StepDevice, StepImport, StepWalk, StepReview}

// N is the step's number, 1 to 4 (0 for a name that is not a step).
func (s Step) N() int {
	for i, x := range Steps {
		if x == s {
			return i + 1
		}
	}
	return 0
}

// Title is "1 Device", "2 Import", "3 Walk the import", "4 Overall review".
func (s Step) Title() string {
	switch s {
	case StepDevice:
		return "1 Device"
	case StepImport:
		return "2 Import"
	case StepWalk:
		return "3 Walk the import"
	case StepReview:
		return "4 Overall review"
	}
	return string(s)
}

// ParseStep reads a step name; ok is false for anything else.
func ParseStep(s string) (Step, bool) {
	for _, x := range Steps {
		if string(x) == s {
			return x, true
		}
	}
	return "", false
}

// Answer is what the admin said about one area of the walk (R-WEB-49).
type Answer string

const (
	AnswerAccepted Answer = "accepted"
	AnswerChanged  Answer = "changed"
	AnswerDeferred Answer = "deferred"
)

// WalkArea is one area of step 3.
type WalkArea string

const (
	AreaInterfaces WalkArea = "interfaces"
	AreaDHCP       WalkArea = "dhcp"
	AreaDNS        WalkArea = "dns"
	AreaFirewall   WalkArea = "firewall"
	AreaRoutes     WalkArea = "routes"
	AreaRouting    WalkArea = "routing"
	AreaOther      WalkArea = "other"
)

// WalkAreas in the fixed order of R-WEB-49.
var WalkAreas = []WalkArea{AreaInterfaces, AreaDHCP, AreaDNS, AreaFirewall, AreaRoutes, AreaRouting, AreaOther}

// Title of the area.
func (a WalkArea) Title() string {
	switch a {
	case AreaInterfaces:
		return "Interfaces and zones"
	case AreaDHCP:
		return "DHCP"
	case AreaDNS:
		return "DNS"
	case AreaFirewall:
		return "Firewall rules and port forwards"
	case AreaRoutes:
		return "Routes"
	case AreaRouting:
		return "Routing (BGP) and VPN"
	case AreaOther:
		return "Everything not mapped"
	}
	return string(a)
}

// N is the area's number in the walk (1 to 7).
func (a WalkArea) N() int {
	for i, x := range WalkAreas {
		if x == a {
			return i + 1
		}
	}
	return 0
}

// ParseArea reads an area name.
func ParseArea(s string) (WalkArea, bool) {
	for _, x := range WalkAreas {
		if string(x) == s {
			return x, true
		}
	}
	return "", false
}

// Conflict is a value the device of step 1 and the import of step 2 disagree on (R-WEB-46, R-WEB-48). It has to be answered: Choice is "device" or "import".
type Conflict struct {
	ID     string   // the key path made safe for a form field name
	Kind   string   // renamed NIC | moved address | changed zone | changed value
	Path   string   // the key path in gateway.yml, with list items named by their `name`
	Device string   // the value step 1 holds
	Import string   // the value the import proposes
	Choice string   // "" until answered
	Area   WalkArea // the walk area the answer touches (it is asked again)
	Peer   bool     // the conflict is in the peer's file (its ID starts with "peer.")
}

// Flow is the state of one session's walk through the steps. The zero value is not usable: NewFlow.
type Flow struct {
	mu          sync.Mutex
	done        map[Step]bool
	skipped     bool // steps 2 and 3 skipped explicitly (no export)
	current     Step
	walk        map[WalkArea]Answer
	prev        map[WalkArea]Answer // what the previous run answered (R-WEB-55): shown, never applied
	conflicts   []Conflict
	restore     []Step // steps done after the one the admin went back to: they come back when it is done again and nothing conflicts
	backTo      Step
	restoreSkip bool            // steps 2 and 3 had been skipped before the admin went back
	overrides   map[string]bool // the named overrides of R-WEB-51 the admin ticked
	// OnStep is called, outside the lock, with each step that is completed (the state file, R-WEB-55).
	OnStep func(Step)
}

// SetOverride ticks or clears a named override of R-WEB-51 (KindDHCPOverlap, KindAddressInUse). An unknown name is an error.
func (f *Flow) SetOverride(kind string, on bool) error {
	known := false
	for _, k := range OverrideKinds {
		known = known || k == kind
	}
	if !known {
		return fmt.Errorf("there is no override named %q", kind)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.overrides == nil {
		f.overrides = map[string]bool{}
	}
	f.overrides[kind] = on
	return nil
}

// Overridden reports whether the named override is ticked.
func (f *Flow) Overridden(kind string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.overrides[kind]
}

// NewFlow is a flow at step 1.
func NewFlow() *Flow {
	return &Flow{done: map[Step]bool{}, current: StepDevice, walk: map[WalkArea]Answer{}}
}

func (f *Flow) allWalked() bool {
	for _, a := range WalkAreas {
		if f.walk[a] == "" {
			return false
		}
	}
	return true
}

func (f *Flow) isDone(s Step) bool {
	switch s {
	case StepImport:
		return f.done[s] || f.skipped && f.done[StepDevice]
	case StepWalk:
		return f.skipped && f.done[StepDevice] || f.done[s] && f.allWalked()
	}
	return f.done[s]
}

func (f *Flow) unanswered() int {
	n := 0
	for _, c := range f.conflicts {
		if c.Choice == "" {
			n++
		}
	}
	return n
}

// Done reports whether a step is complete (a skipped step 2 or 3 counts as complete).
func (f *Flow) Done(s Step) bool { f.mu.Lock(); defer f.mu.Unlock(); return f.isDone(s) }

// Current is the first step that is not complete, or the step the admin went back to.
func (f *Flow) Current() Step { f.mu.Lock(); defer f.mu.Unlock(); return f.current }

// Skipped reports that steps 2 and 3 were skipped explicitly.
func (f *Flow) Skipped() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.skipped }

// whyFirst says why a step has to come first.
func whyFirst(s Step) string {
	switch s {
	case StepDevice:
		return "the device description (the NICs, the addresses, the names) has to be complete and valid before anything else uses it"
	case StepImport:
		return "the walk works on the converted configuration: load the export in step 2, or skip steps 2 and 3 when there is no export"
	case StepWalk:
		return "every area of the converted file has to be accepted, changed or marked for later before the whole file is reviewed"
	}
	return "it has to be done first"
}

// Allowed says whether a step may be shown now. When it may not, next is the step that has to be done first and why says so in a sentence.
func (f *Flow) Allowed(step Step) (ok bool, next Step, why string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if step.N() == 0 {
		return false, StepDevice, "there is no step " + strconv.Quote(string(step))
	}
	for _, s := range Steps {
		if s == step {
			break
		}
		if !f.isDone(s) {
			return false, s, fmt.Sprintf("Step %s comes first: %s.", s.Title(), whyFirst(s))
		}
		if s == StepImport && f.unanswered() > 0 {
			return false, StepImport, fmt.Sprintf("Step %s comes first: %d value(s) differ between the device and the import and have to be answered.", s.Title(), f.unanswered())
		}
	}
	return true, step, ""
}

// Complete marks a step done. If the admin had gone back to this step and what was done after it still holds (no unanswered conflict), those steps come back.
func (f *Flow) Complete(step Step) {
	f.mu.Lock()
	f.done[step] = true
	if step == StepImport {
		f.skipped = false
	}
	f.tryRestore()
	f.current = f.first()
	hook := f.OnStep
	f.mu.Unlock()
	if hook != nil {
		hook(step)
	}
}

func (f *Flow) first() Step {
	for _, s := range Steps {
		if !f.isDone(s) {
			return s
		}
	}
	return StepReview
}

func (f *Flow) tryRestore() {
	if f.restore == nil || !f.done[f.backTo] || f.unanswered() > 0 {
		return
	}
	for _, s := range f.restore {
		f.done[s] = true
	}
	if f.restoreSkip {
		f.skipped = true
	}
	f.restore, f.backTo, f.restoreSkip = nil, "", false
}

// Back goes back to a step that is complete or current. What was complete after it is not lost: it comes back when the step is done again and nothing
// conflicts (R-WEB-46); the walk's answers are kept.
func (f *Flow) Back(to Step) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if to.N() == 0 {
		return fmt.Errorf("there is no step %q", to)
	}
	if to.N() > f.current.N() {
		return fmt.Errorf("step %s has not been reached: the next step is %s", to.Title(), f.current.Title())
	}
	var later []Step
	for _, s := range Steps {
		if s.N() > to.N() && f.isDone(s) {
			later = append(later, s)
		}
	}
	if f.restore != nil { // going back twice keeps what the first time kept
		later = append(append([]Step(nil), f.restore...), later...)
	}
	f.restore, f.backTo = later, to
	f.restoreSkip = f.restoreSkip || f.skipped
	for _, s := range Steps {
		if s.N() >= to.N() {
			f.done[s] = false
		}
	}
	f.skipped = false
	f.current = to
	return nil
}

// Skip skips steps 2 and 3: the box has no *Sense export (R-WEB-46). Only after step 1.
func (f *Flow) Skip() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.done[StepDevice] {
		return fmt.Errorf("step %s comes first: %s", StepDevice.Title(), whyFirst(StepDevice))
	}
	f.skipped = true
	f.current = f.first()
	return nil
}

// SetAnswer records the answer of a walk area. The areas are walked in order: an area can be answered only when every one before it was.
func (f *Flow) SetAnswer(a WalkArea, ans Answer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.N() == 0 {
		return fmt.Errorf("there is no area %q", a)
	}
	switch ans {
	case AnswerAccepted, AnswerChanged, AnswerDeferred:
	default:
		return fmt.Errorf("an answer is accepted, changed or deferred, not %q", ans)
	}
	if next := f.nextArea(); next != "" && next.N() < a.N() {
		return fmt.Errorf("area %d (%s) comes first", next.N(), next.Title())
	}
	f.walk[a] = ans
	return nil
}

func (f *Flow) nextArea() WalkArea {
	for _, a := range WalkAreas {
		if f.walk[a] == "" {
			return a
		}
	}
	return ""
}

// NextArea is the first area not answered yet; "" when every area has been.
func (f *Flow) NextArea() WalkArea { f.mu.Lock(); defer f.mu.Unlock(); return f.nextArea() }

// Answer of an area ("" if none).
func (f *Flow) Answer(a WalkArea) Answer { f.mu.Lock(); defer f.mu.Unlock(); return f.walk[a] }

// Answers is a copy of the walk's answers, by area name.
func (f *Flow) Answers() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for a, ans := range f.walk {
		if ans != "" {
			out[string(a)] = string(ans)
		}
	}
	return out
}

// ResetWalk forgets the answers: a different import was loaded.
func (f *Flow) ResetWalk() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.walk = map[WalkArea]Answer{}
	f.done[StepWalk] = false
	f.restore = nil
}

// Previous sets the answers the previous run left (R-WEB-55). They are shown beside the area; they are never applied.
func (f *Flow) Previous(answers map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prev = map[WalkArea]Answer{}
	for k, v := range answers {
		if a, ok := ParseArea(k); ok {
			f.prev[a] = Answer(v)
		}
	}
}

// PreviousAnswer is what the previous run answered for an area.
func (f *Flow) PreviousAnswer(a WalkArea) Answer { f.mu.Lock(); defer f.mu.Unlock(); return f.prev[a] }

// Conflicts is a copy of the conflicts between the device and the import.
func (f *Flow) Conflicts() []Conflict {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Conflict(nil), f.conflicts...)
}

// SetConflicts replaces the conflicts. A conflict that was answered and still holds (same path, same two values) keeps its answer, and so do the walk
// answers of areas it does not touch; the area of a conflict that is new or unanswered is asked again.
func (f *Flow) SetConflicts(cs []Conflict) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := map[string]Conflict{}
	for _, c := range f.conflicts {
		old[c.ID] = c
	}
	for i, c := range cs {
		if o, ok := old[c.ID]; ok && o.Device == c.Device && o.Import == c.Import {
			cs[i].Choice = o.Choice
		}
		if cs[i].Choice == "" {
			f.walk[c.Area] = ""
		}
	}
	f.conflicts = cs
	f.tryRestore()
	f.current = f.first()
}

// Resolve answers one conflict: "device" keeps the device's value, "import" takes the import's.
func (f *Flow) Resolve(id, choice string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if choice != "device" && choice != "import" {
		return fmt.Errorf("a choice is device or import, not %q", choice)
	}
	for i := range f.conflicts {
		if f.conflicts[i].ID == id {
			f.conflicts[i].Choice = choice
			f.tryRestore()
			f.current = f.first()
			return nil
		}
	}
	return fmt.Errorf("no conflict %q", id)
}

// ---- merging the import onto the device (R-WEB-48)

// deviceOwned are the sections of the file that step 1 describes. Under them the DHCP and DNS keys belong to the import, as they do in step 3.
var deviceOwned = map[string]bool{"hostname": true, "links": true, "wan": true, "lan": true, "ha": true}

var importOwnedSeg = map[string]bool{"dhcp": true, "dns": true}

const macPlaceholder = "FILL-IN-MAC-OF-"

// leaf is one scalar of a document: its path (list items named by their `name` when they have one) and the node.
type leaf struct {
	path string
	n    *yaml.Node
}

func leaves(doc *yaml.Node) map[string]leaf {
	out := map[string]leaf{}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i].Value
		if deviceOwned[k] {
			walkLeaves(root.Content[i+1], k, out)
		}
	}
	return out
}

func walkLeaves(n *yaml.Node, path string, out map[string]leaf) {
	switch n.Kind {
	case yaml.ScalarNode:
		out[path] = leaf{path, n}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			if importOwnedSeg[k] {
				continue
			}
			walkLeaves(n.Content[i+1], path+"/"+k, out)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			key := strconv.Itoa(i)
			if c.Kind == yaml.MappingNode {
				if _, nm := mapGet(c, "name"); nm != nil && nm.Kind == yaml.ScalarNode && nm.Value != "" {
					key = nm.Value
				}
			}
			walkLeaves(c, path+"/"+key, out)
		}
	}
}

func conflictKind(path string) (string, WalkArea) {
	last := path[strings.LastIndex(path, "/")+1:]
	switch {
	case last == "mac" || last == "nic" || last == "parent" || last == "device":
		return "renamed NIC", AreaInterfaces
	case last == "zone" || path == "lan/name" || strings.HasSuffix(path, "/zone"):
		return "changed zone", AreaInterfaces
	case strings.Contains(last, "address") || strings.Contains(last, "gateway") || strings.Contains(last, "vip") || last == "peer" || last == "prefix":
		return "moved address", AreaInterfaces
	}
	return "changed value", AreaInterfaces
}

func conflictID(path string) string { return strings.NewReplacer("/", ".", " ", "_").Replace(path) }

// MergeImport maps a converted import onto the device (R-WEB-48): the result is the import with every value of the device's sections that the device
// holds, except where a choice says "import" for that conflict. A MAC placeholder of the converter is filled from the device (it was waiting for exactly
// that); any other value that differs is a conflict, kept at the device's value until the admin chooses. filled lists the placeholders that were filled.
func MergeImport(device, imported string, choices map[string]string) (merged string, conflicts []Conflict, filled []string, err error) {
	dd, err := parseTree(device)
	if err != nil {
		return "", nil, nil, fmt.Errorf("device: %w", err)
	}
	id, err := parseTree(imported)
	if err != nil {
		return "", nil, nil, fmt.Errorf("import: %w", err)
	}
	dev := leaves(dd)
	imp := leaves(id)
	paths := make([]string, 0, len(imp))
	for p := range imp {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	changed := false
	for _, p := range paths {
		d, ok := dev[p]
		if !ok {
			continue
		}
		il := imp[p]
		if il.n.Value == d.n.Value {
			continue
		}
		if strings.HasPrefix(il.n.Value, macPlaceholder) {
			setScalar(il.n, d.n.Value)
			filled = append(filled, p)
			changed = true
			continue
		}
		kind, area := conflictKind(p)
		c := Conflict{ID: conflictID(p), Kind: kind, Path: p, Device: d.n.Value, Import: il.n.Value, Area: area, Choice: choices[conflictID(p)]}
		conflicts = append(conflicts, c)
		if c.Choice != "import" {
			setScalar(il.n, d.n.Value)
			changed = true
		}
	}
	if !changed { // nothing was set: the text stays as the converter wrote it
		return imported, conflicts, filled, nil
	}
	out, err := yamlText(id)
	if err != nil {
		return "", nil, nil, err
	}
	return out, conflicts, filled, nil
}

// setLeaf sets the scalar at a device-owned key path of a document.
func setLeaf(text, path, value string) (string, error) {
	doc, err := parseTree(text)
	if err != nil {
		return text, err
	}
	l, ok := leaves(doc)[path]
	if !ok {
		return text, fmt.Errorf("no value at %s", path)
	}
	setScalar(l.n, value)
	return yamlText(doc)
}

// ApplyDevice follows a change of the device in a document the import was merged into: a value that still holds the old device's value takes the new
// one; a value the admin or an import choice made different from the old device is never touched (R-WEB-46, R-WEB-48).
func ApplyDevice(current, oldDevice, newDevice string) (string, error) {
	cd, err := parseTree(current)
	if err != nil {
		return current, err
	}
	od, err := parseTree(oldDevice)
	if err != nil {
		return current, err
	}
	nd, err := parseTree(newDevice)
	if err != nil {
		return current, err
	}
	cur, old, nw := leaves(cd), leaves(od), leaves(nd)
	changed := false
	for p, c := range cur {
		o, ok1 := old[p]
		n, ok2 := nw[p]
		if ok1 && ok2 && c.n.Value == o.n.Value && n.n.Value != o.n.Value {
			setScalar(c.n, n.n.Value)
			changed = true
		}
	}
	if !changed {
		return current, nil
	}
	return yamlText(cd)
}

// Revalidate checks a converted import against a device: the conflicts, each a renamed NIC, a moved address, a changed zone or another changed value. Every
// one has to be answered (R-WEB-46). A document that does not parse is no conflict: the validator says so.
func Revalidate(device, convertedImport string) []Conflict {
	_, cs, _, err := MergeImport(device, convertedImport, nil)
	if err != nil {
		return nil
	}
	return cs
}

// ---- the texts (R-WEB-54)

// StepText is what a step says to the admin: one set for the page and the console.
type StepText struct {
	Step                      Step
	Asks, Changes, Next, Back string
	Pair                      string // only for a pair; empty otherwise
}

// Lines is the text as lines, labelled; the page shows exactly these strings and the console prints them.
func (t StepText) Lines() []string {
	out := []string{"What this step asks: " + t.Asks, "What changes on this box: " + t.Changes, "What happens next: " + t.Next, "How to go back: " + t.Back}
	if t.Pair != "" {
		out = append(out, "For the pair: "+t.Pair)
	}
	return out
}

// Expectation is the text of a step. A standalone box hides the pair part, never the step (R-WEB-46).
func Expectation(step Step, paired bool) StepText {
	t := StepText{Step: step}
	switch step {
	case StepDevice:
		t.Asks = "the device style, the NIC of each role from this machine's real interfaces, the addresses, and the host name."
		t.Changes = "nothing under /etc and nothing on the network: the draft is checked with the validator and held in this session only."
		t.Next = "step 2, the import of the old firewall's export; with no export, skip steps 2 and 3 and go to the review."
		t.Back = "this is the first step; the form can be changed at any time."
		t.Pair = "the peer's NICs and addresses, the shared addresses and the HA link are asked here, and the peer's file is made with this one."
	case StepImport:
		t.Asks = "the *Sense export, converted in your browser (it is never sent), and which of this machine's interfaces take the old devices' places."
		t.Changes = "nothing under /etc: the conversion is held in this session only, mapped onto the device of step 1; a device value is never overwritten without your choice."
		t.Next = "step 3, the walk through the converted file, one area at a time."
		t.Back = "go back to step 1, Device: the import is checked against the new device and any difference is listed for you to answer again."
		t.Pair = "the peer's interfaces are listed too and its file is converted with them."
	case StepWalk:
		t.Asks = "for each area (interfaces and zones, DHCP, DNS, firewall, routes, routing and VPN, then what was not mapped): accept the proposed value, change it, or mark it for later."
		t.Changes = "nothing under /etc: the answers change the converted file held in this session only."
		t.Next = "step 4, the overall review of the whole file."
		t.Back = "go back to step 1 or step 2; the answers that still hold are kept."
		t.Pair = "the peer's file has the same areas and is shown beside this node's."
	case StepReview:
		t.Asks = "the whole file with the changes against the conversion, the validator's result, the zone policies, the secrets still to set, and what was not carried over; then the ending."
		t.Changes = "nothing under /etc before the install: saving writes a draft file in the working folder; the install is a separate command with sudo on the console."
		t.Next = "the ending you choose: save and install (the console offers the install and the takeover), a Terraform plan, or a draft only."
		t.Back = "go back to any earlier step; what you answered is kept."
		t.Pair = "both nodes' files are checked and saved together, the peer's first."
	}
	if !paired {
		t.Pair = ""
	}
	return t
}

// ExpectationText is the text of a step as the console prints it.
func ExpectationText(step Step, paired bool) string {
	return step.Title() + "\n  " + strings.Join(Expectation(step, paired).Lines(), "\n  ")
}
