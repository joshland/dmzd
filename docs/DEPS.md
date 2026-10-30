# Dependencies

The standard library first. A new module needs a row here: what, why, what the alternative was.

| Module | Why | Alternative considered |
|---|---|---|
| honnef.co/go/tools (tool: staticcheck) | static analysis in `make check` | `go vet` alone (finds less) |
| golang.org/x/vuln (tool: govulncheck) | known-vulnerability scan, `make vuln` | none; manual advisory review |
| gopkg.in/yaml.v3 | YAML parser: its `Node` API gives the document structure, anchors, merge keys and scalar styles; dmzd resolves plain scalars itself with YAML 1.1 rules (R-CFG-2, Q-CFG-1) | `goccy/go-yaml`, `sigs.k8s.io/yaml` (both resolve scalars by YAML 1.2 / JSON rules; `yes`/`off` stay strings); yaml.v3 decoding into `any` also gives 1.2 results and loses key order. Chosen after testing the R-CFG-2 cases and anchors, merges and repeated keys against PyYAML (`TestDifferential_PyYAML`) |
| github.com/santhosh-tekuri/jsonschema/v6 | validates the examples against `reference/gateway.schema.json`, JSON Schema 2020-12 (R-CFG-46); test only so far, not linked into a binary | `google/jsonschema-go` (no 2020-12 `$ref`/`$dynamicRef` completeness claimed), hand-written checks (that is T2, and does not replace the schema as a check) |
| github.com/hashicorp/terraform-plugin-framework (module `terraform/`, not in the main go.mod) | the Terraform provider's protocol and schema types | the older SDKv2 (maintenance mode) or writing the plugin protocol by hand |

The two tools are `tool` directives in go.mod and run as `go tool staticcheck` / `go tool govulncheck`; they are not linked into any binary.
