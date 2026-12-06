// SPDX-License-Identifier: GPL-2.0-only

// Package tfplan writes the Terraform demo plan of dmzd-webbs (R-WEB-62, Q-WEB-7): a folder that deploys the reviewed gateway.yml of one or two nodes
// with the dmz provider. webbs only writes files: it never runs terraform or tofu, and never writes a secret value or a token (R-WEB-16, Q-SEC-4);
// secrets appear by name, their values come from sensitive variables.
package tfplan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// DefaultDirName is the plan folder under the operating user's home (never /root, see webbs.ResolveHome).
const DefaultDirName = ".dmzd/terraform"

// Node is one box: its name and its reviewed gateway.yml.
type Node struct {
	Name string
	Doc  []byte
}

// Options is what Write needs. Dir is the folder (created 0700).
type Options struct {
	Dir   string
	Nodes []Node
}

// Secret is one open secret: the key of dmz_secret, the file it names and what it is for.
type Secret struct {
	Key, Path, Purpose string
}

// Result says what was written.
type Result struct {
	Dir     string
	Files   []string // relative paths, sorted
	Nodes   []string
	Secrets []Secret // the distinct secrets over all nodes, by key
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

func ident(s string) string { return strings.NewReplacer("-", "_", ".", "_", "/", "_").Replace(s) }

// Write writes the plan (R-WEB-62). It refuses a folder under /root, a bad or repeated node name, a node count other than one or two, and a document
// that is not YAML. Nothing is written when it refuses.
func Write(o Options) (Result, error) {
	var res Result
	if len(o.Nodes) < 1 || len(o.Nodes) > 2 {
		return res, errors.New("a Terraform plan takes one node file, or two for a pair")
	}
	dir := filepath.Clean(o.Dir)
	if !filepath.IsAbs(dir) {
		return res, fmt.Errorf("plan folder %q must be an absolute path", o.Dir)
	}
	if dir == "/root" || strings.HasPrefix(dir, "/root/") {
		return res, errors.New("refusing to write under /root: run webbs as the operating user")
	}
	seen := map[string]bool{}
	secrets := map[string]Secret{}
	perNode := map[string][]Secret{}
	for _, n := range o.Nodes {
		if !nameRE.MatchString(n.Name) {
			return res, fmt.Errorf("node name %q: use lower case letters, digits and '-', starting with a letter", n.Name)
		}
		if seen[n.Name] {
			return res, fmt.Errorf("node name %q is used twice", n.Name)
		}
		seen[n.Name] = true
		doc, err := config.Parse(n.Doc)
		if err != nil {
			return res, fmt.Errorf("node %s: %w", n.Name, err)
		}
		for _, r := range secretfiles.Needed(doc) {
			s := Secret{Key: r.Key, Path: r.Path, Purpose: r.Purpose}
			secrets[r.Key] = s
			perNode[n.Name] = append(perNode[n.Name], s)
		}
		res.Nodes = append(res.Nodes, n.Name)
	}
	for _, s := range secrets {
		res.Secrets = append(res.Secrets, s)
	}
	sort.Slice(res.Secrets, func(i, j int) bool { return res.Secrets[i].Key < res.Secrets[j].Key })

	files := map[string]string{
		"main.tf":                  mainTF(o.Nodes),
		"variables.tf":             variablesTF(o.Nodes, res.Secrets),
		"secrets.tf":               secretsTF(o.Nodes, perNode),
		"terraform.tfvars.example": tfvarsExample(o.Nodes, res.Secrets),
		"README.md":                readme(o.Nodes, res.Secrets),
		"secrets.env":              secretsEnv(o.Nodes, res.Secrets), // R-WEB-71
	}
	for _, n := range o.Nodes {
		files["nodes/"+n.Name+".yml"] = string(n.Doc)
	}
	if err := os.MkdirAll(filepath.Join(dir, "nodes"), 0o700); err != nil {
		return res, err
	}
	for _, d := range []string{dir, filepath.Join(dir, "nodes")} {
		if err := os.Chmod(d, 0o700); err != nil {
			return res, err
		}
	}
	for rel, text := range files {
		p := filepath.Join(dir, rel)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			return res, err
		}
		if err := os.Chmod(p, 0o600); err != nil {
			return res, err
		}
		res.Files = append(res.Files, rel)
	}
	sort.Strings(res.Files)
	res.Dir = dir
	return res, nil
}

func mainTF(nodes []Node) string {
	var b strings.Builder
	b.WriteString("# Written by dmzd-webbs (R-WEB-62). Deploys the reviewed gateway.yml of each node with the dmz provider.\n")
	b.WriteString("# Run Terraform ON the node over its unix socket (the default endpoint) until the API listener is reachable from outside (Q-API-1).\n\n")
	b.WriteString("terraform {\n  required_providers {\n    dmz = { source = \"firewallers/dmz\" }\n  }\n}\n")
	for _, n := range nodes {
		id := ident(n.Name)
		fmt.Fprintf(&b, "\nprovider \"dmz\" {\n  alias       = \"%s\"\n  endpoint    = var.%s_endpoint\n  token       = var.%s_token\n  cert_sha256 = var.%s_cert_sha256\n}\n", n.Name, id, id, id)
		fmt.Fprintf(&b, "\nresource \"dmz_config\" \"%s\" {\n  provider       = dmz.%s\n  document       = file(\"${path.module}/nodes/%s.yml\")\n  window_minutes = var.window_minutes\n}\n", n.Name, n.Name, n.Name)
		fmt.Fprintf(&b, "\ndata \"dmz_status\" \"%s\" {\n  provider   = dmz.%s\n  depends_on = [dmz_config.%s]\n}\n", n.Name, n.Name, n.Name)
	}
	b.WriteString("\n# A field node is one more provider alias, one dmz_config and one nodes/<name>.yml, as above. Example, left commented out:\n#\n")
	b.WriteString("# provider \"dmz\" {\n#   alias       = \"site-a\"\n#   endpoint    = var.site_a_endpoint\n#   token       = var.site_a_token\n#   cert_sha256 = var.site_a_cert_sha256\n# }\n#\n")
	b.WriteString("# resource \"dmz_config\" \"site-a\" {\n#   provider       = dmz.site-a\n#   document       = file(\"${path.module}/nodes/site-a.yml\")\n#   window_minutes = var.window_minutes\n# }\n")
	b.WriteString("\n")
	for _, n := range nodes {
		fmt.Fprintf(&b, "output \"%s_version\" {\n  value = data.dmz_status.%s.version\n}\n\n", ident(n.Name), n.Name)
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func variablesTF(nodes []Node, secrets []Secret) string {
	var b strings.Builder
	b.WriteString("# Tokens, fingerprints and secret values are variables: nothing secret is in these files (Q-SEC-4).\n")
	b.WriteString("\nvariable \"window_minutes\" {\n  type        = number\n  default     = 5\n  description = \"Minutes the box waits for the apply to be confirmed before it rolls back.\"\n}\n")
	for _, n := range nodes {
		id := ident(n.Name)
		fmt.Fprintf(&b, "\nvariable \"%s_endpoint\" {\n  type    = string\n  default = \"unix:///run/dmz/dmzd.sock\"\n}\n", id)
		fmt.Fprintf(&b, "\nvariable \"%s_token\" {\n  type      = string\n  sensitive = true\n}\n", id)
		fmt.Fprintf(&b, "\nvariable \"%s_cert_sha256\" {\n  type    = string\n  default = \"\"\n}\n", id)
	}
	for _, s := range secrets {
		fmt.Fprintf(&b, "\nvariable \"secret_%s\" {\n  type      = string\n  sensitive = true\n  ephemeral = true\n  # %s\n}\n", ident(s.Key), s.Purpose)
	}
	return b.String()
}

func secretsTF(nodes []Node, perNode map[string][]Secret) string {
	var b strings.Builder
	b.WriteString("# One dmz_secret per secret the configuration names (write-only value, Terraform 1.11 or newer). Only names are here; the values come from variables.\n")
	any := false
	for _, n := range nodes {
		for _, s := range perNode[n.Name] {
			any = true
			fmt.Fprintf(&b, "\nresource \"dmz_secret\" \"%s_%s\" {\n  provider = dmz.%s\n  key      = \"%s\"\n  value    = var.secret_%s\n  # %s (%s)\n}\n", ident(n.Name), ident(s.Key), n.Name, s.Key, ident(s.Key), s.Purpose, s.Path)
		}
	}
	if !any {
		b.WriteString("\n# The configurations name no secret file: nothing to set.\n")
	}
	return b.String()
}

func tfvarsExample(nodes []Node, secrets []Secret) string {
	var b strings.Builder
	b.WriteString("# Copy to terraform.tfvars and fill in. Placeholders only: keep the real file private (mode 0600) and out of version control.\n\nwindow_minutes = 5\n")
	for _, n := range nodes {
		id := ident(n.Name)
		fmt.Fprintf(&b, "\n%s_endpoint    = \"unix:///run/dmz/dmzd.sock\"   # or \"https://ADDRESS:8443\" once the listener is reachable\n", id)
		fmt.Fprintf(&b, "%s_token       = \"PASTE-THE-TOKEN-PRINTED-BY-dmzd-token-create-terraform\"\n", id)
		fmt.Fprintf(&b, "%s_cert_sha256 = \"SHA-256-FINGERPRINT-OF-/etc/dmz/api.crt-HEX\"   # not needed on the unix socket\n", id)
	}
	if len(secrets) > 0 {
		b.WriteString("\n")
	}
	for _, s := range secrets {
		fmt.Fprintf(&b, "secret_%s = \"VALUE-OF-%s\"\n", ident(s.Key), strings.ToUpper(ident(s.Key)))
	}
	return b.String()
}

func readme(nodes []Node, secrets []Secret) string {
	var b strings.Builder
	var names []string
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	b.WriteString("# dmzd Terraform plan\n\nWritten by `dmzd-webbs terraform` for: " + strings.Join(names, ", ") + ". webbs only wrote these files; it did not run Terraform and it holds no token or secret value.\n\n")
	b.WriteString("## Order\n\n")
	b.WriteString("1. **Bootstrap** each node first, as the dmzd documentation says (`dmzd-webbs`, then `sudo dmzd-webbs install FILE`, the takeover and `sudo dmzctl host confirm`), so the box answers and has an API.\n")
	b.WriteString("2. **Mint a token** on each node (the secret is printed once; webbs never shows or stores a token):\n\n       sudo dmzd token create terraform apply\n\n   Put it in `terraform.tfvars` (copy `terraform.tfvars.example`; mode 0600).\n")
	b.WriteString("3. Run Terraform **on the node**, over its unix socket, until the API listener is reachable from outside (Q-API-1). It needs Terraform 1.11 or newer, or OpenTofu, and the `firewallers/dmz` provider.\n\n       terraform init\n       terraform plan\n       terraform apply\n\n")
	b.WriteString("`plan` validates each document on its box and lists the errors. `apply` applies the document, checks the box still answers and confirms.\n\n")
	b.WriteString("## The confirm window and rollback\n\n`window_minutes` (default 5): the box rolls back to its previous configuration unless the apply is confirmed in time. If an apply is not confirmed, wait for the window to run out and the box returns by itself.\n\n")
	b.WriteString("## Changes made on a box\n\nA document edited on a box shows up as a change in the next `terraform plan`. After the first apply the box is **Terraform-managed** until you run `dmzctl unmanage` on that node.\n\n")
	b.WriteString("## Secrets\n\n")
	if len(secrets) == 0 {
		b.WriteString("The configurations name no secret file.\n")
	} else {
		b.WriteString("`secrets.tf` has one `dmz_secret` per name; fill `secrets.env` (every variable, empty; `set -a; . ./secrets.env; set +a` before `terraform apply`), set `secret_*` in `terraform.tfvars`, or set a value by hand on the node:\n\n")
		for _, s := range secrets {
			fmt.Fprintf(&b, "- `%s` (%s): `sudo dmzctl secret set %s`\n", s.Key, s.Purpose, s.Path)
		}
	}
	b.WriteString("\n## More nodes\n\nAdd a field node as `main.tf` shows (commented example): a provider alias, a `dmz_config`, a `nodes/<name>.yml`, and its variables.\n")
	return b.String()
}

// secretsEnv is the env file of R-WEB-71: every variable Terraform reads a secret from, named with an empty value for the admin to fill (mode 0600 like
// every file of the plan). It is sourced before terraform apply (set -a; . ./secrets.env; set +a); no value is ever written by webbs.
func secretsEnv(nodes []Node, secrets []Secret) string {
	var b strings.Builder
	b.WriteString("# Written by dmzd-webbs (R-WEB-71). Fill in each value, then: set -a; . ./secrets.env; set +a; terraform apply\n")
	b.WriteString("# Keep this file mode 0600 and out of version control.\n")
	for _, n := range nodes {
		fmt.Fprintf(&b, "\n# the API token of %s (dmzd token create terraform on the node)\nTF_VAR_%s_token=\n", n.Name, ident(n.Name))
	}
	for _, s := range secrets {
		fmt.Fprintf(&b, "\n# %s: %s\nTF_VAR_secret_%s=\n", s.Path, s.Purpose, ident(s.Key))
	}
	return b.String()
}
