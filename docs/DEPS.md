# Dependencies

The standard library first. A new module needs a row here: what, why, what the alternative was.

| Module | Why | Alternative considered |
|---|---|---|
| honnef.co/go/tools (tool: staticcheck) | static analysis in `make check` | `go vet` alone (finds less) |
| golang.org/x/vuln (tool: govulncheck) | known-vulnerability scan, `make vuln` | none; manual advisory review |

Both are `tool` directives in go.mod and run as `go tool staticcheck` / `go tool govulncheck`; they are not linked into any binary.
