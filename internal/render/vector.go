// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// VectorConfig is the typed form of `logging.ship.loki` plus the node facts that become labels. It holds no secret: CredentialsFile is a path that Vector itself
// reads through its `file` secret backend (a JSON file with the keys user and password).
type VectorConfig struct {
	URL             string            // http:// or https:// Loki base URL
	CredentialsFile string            // absolute path, optional
	Tenant          string            // X-Scope-OrgID, optional
	Node            string            // label node
	HARole          string            // label ha_role (optional)
	Zone            string            // label zone (optional)
	Labels          map[string]string // extra static labels
	BufferMB        int               // 0: memory buffer; 256..4096: disk buffer in DataDir
	DataDir         string            // default /var/lib/vector
	HALog           bool              // an HA node: keepalived's log file is read directly (R-HA-56, Q-HA-53)
}

// VectorUnits are the journal units that are shipped (a trailing * is a prefix match); the kernel lines tagged dmz-drop are shipped as well.
var VectorUnits = []string{
	"dmz*", "kea-dhcp4-server.service", "kresd@*", "dnsdist.service", "bird.service",
	"keepalived.service", "conntrackd.service", "wg-quick@*",
}

var (
	vecLabelKey = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	vecTenant   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,150}$`)
	vecValue    = regexp.MustCompile(`^[A-Za-z0-9_.:/@+-]{1,128}$`)
)

// Validate checks the key; it never touches the credentials file.
func (c VectorConfig) Validate() error {
	if !strings.HasPrefix(c.URL, "http://") && !strings.HasPrefix(c.URL, "https://") || strings.ContainsAny(c.URL, "\"\\\n\r \t") || len(c.URL) < 9 {
		return fmt.Errorf("logging.ship.loki.url: want an http:// or https:// URL, got %q", c.URL)
	}
	if c.CredentialsFile != "" && (!strings.HasPrefix(c.CredentialsFile, "/") || strings.ContainsAny(c.CredentialsFile, "\"\\\n\r")) {
		return fmt.Errorf("logging.ship.loki.credentials_file: want an absolute path, got %q", c.CredentialsFile)
	}
	if c.Tenant != "" && !vecTenant.MatchString(c.Tenant) {
		return fmt.Errorf("logging.ship.loki.tenant: %q is not [A-Za-z0-9_.-]{1,150}", c.Tenant)
	}
	for k, v := range c.Labels {
		if !vecLabelKey.MatchString(k) || k == "node" || k == "unit" || k == "tag" {
			return fmt.Errorf("logging.ship.loki.labels: key %q is not allowed", k)
		}
		if !vecValue.MatchString(v) {
			return fmt.Errorf("logging.ship.loki.labels.%s: value %q is not allowed", k, v)
		}
	}
	for name, v := range map[string]string{"node": c.Node, "ha_role": c.HARole, "zone": c.Zone} {
		if v != "" && !vecValue.MatchString(v) {
			return fmt.Errorf("label %s: value %q is not allowed", name, v)
		}
	}
	if c.BufferMB != 0 && (c.BufferMB < 256 || c.BufferMB > 4096) {
		return fmt.Errorf("logging.ship.loki.buffer_mb: want 0 or 256 to 4096, got %d", c.BufferMB)
	}
	if c.DataDir != "" && !strings.HasPrefix(c.DataDir, "/") {
		return fmt.Errorf("vector data dir: want an absolute path, got %q", c.DataDir)
	}
	return nil
}

// vecRedact is the VRL of the redaction step: the value after a secret-named word is blanked. `$$` is Vector's escape for a literal dollar.
const vecRedact = `msg = string(.message) ?? ""
msg = replace(msg, r'(?i)(token|password|passwd|secret|authorization|psk|private[ _]key)(\s*[=:]\s*|\s+)("[^"]*"|\S+)', "$${1}$${2}[redacted]")
msg = replace(msg, r'(?i)(bearer)\s+\S+', "$${1} [redacted]")
.message = msg
.unit = string(._SYSTEMD_UNIT) ?? string(.SYSLOG_IDENTIFIER) ?? "kernel"
.tag = string(.SYSLOG_IDENTIFIER) ?? "none"
if !match(.unit, r'^[A-Za-z0-9@._:-]{1,64}$') { .unit = "other" }
if !match(.tag, r'^[A-Za-z0-9@._:-]{1,64}$') { .tag = "other" }
`

// vecKeep is the VRL condition of the unit filter.
func vecKeep() string {
	var parts []string
	for _, u := range VectorUnits {
		if p, ok := strings.CutSuffix(u, "*"); ok {
			parts = append(parts, fmt.Sprintf("starts_with(unit, %q)", p))
		} else {
			parts = append(parts, fmt.Sprintf("unit == %q", u))
		}
	}
	// the firewall's drop log is the kernel's: a local process that logs "dmz-drop: ..." itself is not shipped (it would choose its own tag)
	parts = append(parts, `(string(._TRANSPORT) ?? "") == "kernel" && starts_with(string(.message) ?? "", "dmz-drop: ")`)
	// R-HA-56: a line dmzd copied from the HA log file into the journal is skipped; the file source ships the original
	// VRL takes neither a line that starts with an operator nor a newline inside parentheses (Vector 0.57, bed V29): the test is one line
	return "unit = string(._SYSTEMD_UNIT) ?? \"\"\nkeep = " + strings.Join(parts, " || ") + "\n!exists(.DMZ_FORWARDED) && keep"
}

// vecHALog is the remap of the HA log file's lines (R-HA-56): the unit and the identifier they would have had in the journal, keepalived's
// ctime prefix dropped, so the labels and the redaction treat them like the journal's lines.
const vecHALog = `line = string(.message) ?? ""
._SYSTEMD_UNIT = "keepalived.service"
if starts_with(line, "dmz-ha: ") {
  .SYSLOG_IDENTIFIER = "dmz-ha"
  .message = slice!(line, 8)
} else {
  .SYSLOG_IDENTIFIER = "keepalived"
  .message = replace(line, r'^[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}: ', "")
}
`

// Render returns the Vector configuration (TOML) for the key. Everything in it is derived from the typed struct; there is no secret in it.
// vectorDiskMin is the smallest disk buffer Vector accepts: 256 MiB of data plus its 32-byte header (Vector refuses 256 << 20 with "max_buffer_size
// ... must be greater than or equal to 268435488 bytes", rig-1 run 1627, report-133), so buffer_mb 256 renders this.
const vectorDiskMin = 268435488

func (c VectorConfig) Render() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	dd := c.DataDir
	if dd == "" {
		dd = "/var/lib/vector"
	}
	var b strings.Builder
	b.WriteString("# Generated by dmzd (logging.ship.loki). Do not edit; dmzd rewrites it. No secret is in this file.\n")
	fmt.Fprintf(&b, "data_dir = %q\n\n", dd)
	if c.CredentialsFile != "" {
		fmt.Fprintf(&b, "[secret.dmz]\ntype = \"file\"\npath = %q\n\n", c.CredentialsFile)
	}
	b.WriteString("[sources.journal]\ntype = \"journald\"\ncurrent_boot_only = false\n\n")
	b.WriteString("[transforms.select]\ntype = \"filter\"\ninputs = [\"journal\"]\ncondition = '''\n" + vecKeep() + "\n'''\n\n")
	inputs := `["select"]`
	if c.HALog { // R-HA-56: keepalived's log is read from its file, so a journal that stops reading delays nothing shipped from it
		fmt.Fprintf(&b, "[sources.halog]\ntype = \"file\"\ninclude = [%q]\nread_from = \"beginning\"\n\n", paths.HALogFile)
		b.WriteString("[transforms.halog_fields]\ntype = \"remap\"\ninputs = [\"halog\"]\nsource = '''\n" + vecHALog + "'''\n\n")
		inputs = `["select", "halog_fields"]`
	}
	b.WriteString("[transforms.redact]\ntype = \"remap\"\ninputs = " + inputs + "\nsource = '''\n" + vecRedact + "'''\n\n")
	b.WriteString("[sinks.loki]\ntype = \"loki\"\ninputs = [\"redact\"]\n")
	// Vector 0.57 refuses a label template with no literal prefix unless this is set (bed V29). The two templated labels, unit and tag, are
	// bounded by the redact step (a fixed character set and length, else "other"); unit is journald's own field and the filter takes only
	// dmzd's units and the kernel's drop lines, so a local process cannot mint label values.
	b.WriteString("dangerously_allow_unconfined_template_resolution = true\n")
	fmt.Fprintf(&b, "endpoint = %q\n", c.URL)
	b.WriteString("encoding.codec = \"text\"\nremove_label_fields = true\nout_of_order_action = \"accept\"\n")
	if c.Tenant != "" {
		fmt.Fprintf(&b, "tenant_id = %q\n", c.Tenant)
	}
	if c.CredentialsFile != "" {
		b.WriteString("\n[sinks.loki.auth]\nstrategy = \"basic\"\nuser = \"SECRET[dmz.user]\"\npassword = \"SECRET[dmz.password]\"\n")
	}
	labels := map[string]string{"node": c.Node, "ha_role": c.HARole, "zone": c.Zone}
	for k, v := range c.Labels {
		labels[k] = v
	}
	keys := make([]string, 0, len(labels))
	for k, v := range labels {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	b.WriteString("\n[sinks.loki.labels]\nunit = \"{{ unit }}\"\ntag = \"{{ tag }}\"\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", k, strconv.Quote(labels[k]))
	}
	b.WriteString("\n[sinks.loki.buffer]\n")
	if c.BufferMB == 0 {
		b.WriteString("type = \"memory\"\nmax_events = 5000\nwhen_full = \"drop_newest\"\n")
	} else {
		fmt.Fprintf(&b, "type = \"disk\"\nmax_size = %d\nwhen_full = \"drop_newest\"\n", max(int64(c.BufferMB)<<20, vectorDiskMin))
	}
	return b.String(), nil
}
