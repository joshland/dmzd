// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/webbs/tfplan"
	"gopkg.in/yaml.v3"
)

// The Terraform ending of the review (R-WEB-62) and the bootstrap document ending (R-WEB-61, R-WEB-64). The page only calls the writer of package tfplan;
// it never runs terraform and never sees a token or a secret value.

func (s *Server) tfuiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /review/terraform", s.guard(s.gated(StepReview, s.postReviewTerraform)))
	mux.HandleFunc("GET /review/bootstrap", s.guard(s.gated(StepReview, s.getReviewBootstrap)))
}

var tfNodeBad = regexp.MustCompile(`[^a-z0-9-]+`)

// tfNodeName is the node name of a file: its `hostname`, else the fallback, cleaned as the tfplan subcommand cleans a file name.
func tfNodeName(doc, fallback string) string {
	var in struct {
		Hostname string `yaml:"hostname"`
	}
	n := fallback
	if err := yaml.Unmarshal([]byte(doc), &in); err == nil && in.Hostname != "" {
		n = in.Hostname
	}
	n = strings.Trim(tfNodeBad.ReplaceAllString(strings.ToLower(n), "-"), "-")
	if n == "" || n[0] < 'a' || n[0] > 'z' {
		n = "node" + n
	}
	return n
}

// tfDir is the plan folder: the option, else ~/.dmzd/terraform of the operating user (never /root, R-WEB-41).
func (s *Server) tfDir() (string, error) {
	if s.opt.TFDir != "" {
		return s.opt.TFDir, nil
	}
	home, err := SystemHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, tfplan.DefaultDirName), nil
}

func (s *Server) postReviewTerraform(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/review", "Back to the review") {
		return
	}
	p := s.reviewPage()
	var nodes []tfplan.Node
	for i, f := range p.Files {
		if !f.Valid {
			s.refuse(w, http.StatusConflict, "Not valid yet: "+f.Name+" has problems; no Terraform plan was written.", "Nothing was written. Fix the file in the editor, then come back to the review.", "/review", "Back to the review")
			return
		}
		fb := "node-" + strconv.Itoa(i+1)
		if p.Paired && i == 1 {
			fb = s.pair.Link().Info.Name
		}
		nodes = append(nodes, tfplan.Node{Name: tfNodeName(f.YAML, fb), Doc: []byte(f.YAML)})
	}
	if len(nodes) == 2 && nodes[0].Name == nodes[1].Name {
		nodes[1].Name += "-2"
	}
	dir, err := s.tfDir()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "There is no folder to write the plan to ("+err.Error()+").", "Nothing was written. Run dmzd-webbs as the operating user, or use dmzd-webbs terraform --dir DIR FILE on the saved files.", "/review", "Back to the review")
		return
	}
	res, err := tfplan.Write(tfplan.Options{Dir: dir, Nodes: nodes})
	if err != nil {
		s.refuse(w, http.StatusConflict, "The Terraform plan could not be written: "+err.Error(), "Nothing was written. Fix what is named, then try again from the review.", "/review", "Back to the review")
		return
	}
	s.opt.Activity.Event("terraform-plan-written", "path", res.Dir, "nodes", strconv.Itoa(len(res.Nodes)), "secrets", strconv.Itoa(len(res.Secrets)))
	s.opt.Activity.Step(StepTerraformWritten, res.Dir)
	s.render(w, "terraform", map[string]any{"Bar": s.bar(), "Res": res, "Nodes": strings.Join(res.Nodes, ", ")})
}

// getReviewBootstrap serves the bootstrap document of this node's file (node=peer: the peer's) as a download (R-WEB-61).
func (s *Server) getReviewBootstrap(w http.ResponseWriter, r *http.Request) {
	p := s.reviewPage()
	i := 0
	if r.URL.Query().Get("node") == "peer" && len(p.Files) > 1 {
		i = 1
	}
	f := p.Files[i]
	if !f.Valid {
		s.refuse(w, http.StatusConflict, "Not valid yet: "+f.Name+" has problems; there is no bootstrap document.", "Fix the file in the editor first.", "/review", "Back to the review")
		return
	}
	b, err := BootstrapDocument([]byte(f.YAML))
	if err != nil {
		s.refuse(w, http.StatusConflict, err.Error(), "Fix the file in the editor first.", "/review", "Back to the review")
		return
	}
	s.opt.Activity.Event("bootstrap-document", "node", strconv.Itoa(i))
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="gateway-bootstrap.yml"`)
	_, _ = w.Write(b)
}

// tfuiTmpl: the Terraform result page and the blocks the review page includes.
const tfuiTmpl = `
{{define "terraform"}}{{template "head"}}
<section>
{{template "flowbar" .Bar}}
<h2>Terraform plan written</h2>
<p class="ok">The plan for {{.Nodes}} is in <code>{{.Res.Dir}}</code> ({{len .Res.Files}} files, mode 0600 in a 0700 folder).</p>
<h3>Next, in a terminal</h3>
<pre>cd {{.Res.Dir}}
terraform init
terraform plan
terraform apply</pre>
<p>The token for <code>terraform.tfvars</code> is minted by you on the node: <code>dmzd token create terraform apply</code>. It never passes through webbs, and webbs never runs Terraform.</p>
{{if .Res.Secrets}}<h3>Open secrets</h3>
<p>Enter each one yourself, in a terminal:</p>
<ul>{{range .Res.Secrets}}<li><code>sudo dmzctl secret set {{.Path}}</code> <span class="mut">({{.Key}}: {{.Purpose}})</span></li>{{end}}</ul>{{end}}
<p><a href="/review">Back to the review</a></p>
</section>
{{template "foot"}}{{end}}

{{define "bootstrapend"}}
<h3>Bootstrap document for the box</h3>
<p>The minimal file that makes the box reachable and manageable: its links, addresses, host name, the HA link of a pair and the <code>api</code> service. None of the migrated policy is in it; Terraform carries that afterwards.</p>
<p><a href="/review/bootstrap">Download the bootstrap document</a>{{if .Paired}} · <a href="/review/bootstrap?node=peer">the peer's bootstrap document</a>{{end}}</p>
<p>On the box, place it with <code>sudo dmzd-webbs install</code> (the takeover and its confirm follow), then run <code>dmzctl host check --tf-ready</code>. When every item is OK the box is Terraform-ready.</p>
{{end}}

{{define "delivery"}}
<h3>How does this reach the box?</h3>
<p>Two routes, your choice; both end in the same document and the same <code>dmzctl host check --tf-ready</code>.</p>
<ul>
<li><strong>At the console:</strong> on a bare box, <code>dmzctl installer enable</code>, log in as <code>installer</code> and run <code>dmzctl installer dialog</code>. The dialog asks the questions of step 1 and writes the bootstrap document.</li>
<li><strong>From your workstation:</strong> on the node, <code>dmzctl webbs on --listen ADDR</code>, then open this page from the workstation's browser on that address.</li>
</ul>
{{end}}`
