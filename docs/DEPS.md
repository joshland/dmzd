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

## Build and development tools outside Go

| Tool | Why | Alternative considered |
|---|---|---|
| Zig 0.17 (`zig`; build dependency of `hook/kea-leaselink`, `makedepends` of the Arch package) | builds the Kea hook `kea-leaselink` (Q-DNS-10, R-DNSN-13): a small native binary that starts in about a millisecond, so Kea's fork per lease event stays cheap. Nothing at run time depends on Zig. `make check` does not require it and runs `zig build test` only when `zig` is installed. | C (needs a toolchain and libc headers; the owner's hook already exists in Zig); the Go child `dmzd dns-hook` (a Go runtime start per event, the cost Q-DNS-10 removes). It stays in the tree as the oracle of the differential test (`internal/dnsnames/hookzig_test.go`) and a diagnostic command, never as a runtime fallback. |
| `zig-ref/` (git-ignored) | a local copy of the Zig **source** tree for reading the standard library while working on the hook. `tools/zig-ref.sh` downloads the latest release source tarball (sha256 checked against `https://ziglang.org/download/index.json`) and unpacks it, never running it. A development convenience only: not needed to build, test or package anything. | reading ziglang.org/documentation or the installed `/usr/lib/zig` |

**Exception packaging (owner, 2026-11-14; written down, not built).** Zig is a hard build dependency of the `dmzd` package, and Kea starts `/usr/share/kea/scripts/kea-leaselink` directly. For an operating system with no Zig
support, a future exception package would install a hook that is the Go `dmzd dns-hook` invoked directly by Kea's `run_script` entry: a different rendered `script` path chosen at packaging or configuration time,
never a runtime chain, with the K2 numbers of the Go child (rig runs 319 and 321) as its known limit. The Debian rules (`DMZD_NO_HOOK=1`) and the RPM spec (`--without hook`) already build a package without the Zig hook for
that case; `dmzctl doctor` then reports AL-DNSN-1 on a node with lease names until the exception hook exists.
