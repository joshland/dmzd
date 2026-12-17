# Dependencies

The standard library first. A new module needs a row here: what, why, what the alternative was.

| Module | Why | Alternative considered |
|---|---|---|
| honnef.co/go/tools (tool: staticcheck) | static analysis in `make check` | `go vet` alone (finds less) |
| golang.org/x/vuln (tool: govulncheck) | known-vulnerability scan, `make vuln` | none; manual advisory review |
| gopkg.in/yaml.v3 (also in module `terraform/` since 2.1.25) | YAML parser (in the provider: comparing the box's document with the state's as data, R-API-24): its `Node` API gives the document structure, anchors, merge keys and scalar styles; dmzd resolves plain scalars itself with YAML 1.1 rules (R-CFG-2, Q-CFG-1) | `goccy/go-yaml`, `sigs.k8s.io/yaml` (both resolve scalars by YAML 1.2 / JSON rules; `yes`/`off` stay strings); yaml.v3 decoding into `any` also gives 1.2 results and loses key order. Chosen after testing the R-CFG-2 cases and anchors, merges and repeated keys against PyYAML (`TestDifferential_PyYAML`) |
| github.com/santhosh-tekuri/jsonschema/v6 | validates the examples against `reference/gateway.schema.json`, JSON Schema 2020-12 (R-CFG-46); test only so far, not linked into a binary | `google/jsonschema-go` (no 2020-12 `$ref`/`$dynamicRef` completeness claimed), hand-written checks (that is T2, and does not replace the schema as a check) |
| rsc.io/qr (BSD-3-Clause, the Go Authors; standard library only, no cgo in the package used) | the QR code of a new WireGuard client's file on the web page (R-API-31; owner, 2026-12-15, Q-WEB-16 point 2: "rsc.io/qr") | writing an encoder in dmzd (a few hundred lines and their tests), or no QR code (the user imports the file by hand) |
| github.com/hashicorp/terraform-plugin-framework (module `terraform/`, not in the main go.mod) | the Terraform provider's protocol and schema types | the older SDKv2 (maintenance mode) or writing the plugin protocol by hand |

**Newer releases** (owner, 2026-12-01: warn, not attack testing): `make deps` (`tools/deps-check.py`) lists every Go module in the repository (the main one and `terraform/`), the two tools, the Go toolchain against the newest patch of its minor line, and the Zig compiler the Kea hook needs (it refuses any other minor, `hook/kea-leaselink/build.zig`). It warns and never fails. The weekly workflow `deps-check.yml` runs it. The hook has no library dependency (no `build.zig.zon`; `std` and system headers only). Patch updates go in as soon as the tests pass; a minor or major update needs a reason in the commit.

The two tools are `tool` directives in go.mod and run as `go tool staticcheck` / `go tool govulncheck`; they are not linked into any binary.

## Setting up an Arch Linux machine

`tools/dev-setup.sh` installs everything below in one go: `--list` prints the packages, `--dry-run` checks the names against the repositories without installing, `--core` installs only what `make check` and `make build` need. Groups: **core** (go, make, git, python with pytest and PyYAML, gzip, xz, zig), **functional** (bird, chrony, kea, dhcp-helper, keepalived, nftables, iptables, wireguard-tools, dnsdist, knot-resolver, conntrack-tools, tcpdump, iproute2: the real daemons that the local functional tests run in unprivileged namespaces: R-RTG-5..7, R-TIME-16, `tests/experiments/`) and **browser** (nodejs, chromium: R-WEB-16). After a kernel update, reboot before running the netfilter tests.

## Bundled assets

| Asset | Why | Alternative considered |
|---|---|---|
| Saira, Barlow, JetBrains Mono (woff2, latin subset; `@fontsource` 5.3.0 builds; SIL Open Font License 1.1, texts in `internal/api/ui/fonts/OFL-*.txt`) | the dmzd design system's three families for the home page (R-API-35), served from the box under `font-src 'self'` so the page has them with no internet; about 165 KB in the binary. webbs keeps the system fallback. | Google Fonts (needs the internet and a third-party CSP source), or the system fallback (loses the design's look) |

## Build and development tools outside Go

| Tool | Why | Alternative considered |
|---|---|---|
| Zig 0.17 (`zig`; build dependency of `hook/kea-leaselink`, `makedepends` of the Arch package) | builds the Kea hook `kea-leaselink` (Q-DNS-10, R-DNSN-13): a small native binary that starts in about a millisecond, so Kea's fork per lease event stays cheap. Nothing at run time depends on Zig. `make check` does not require it and runs `zig build test` only when `zig` is installed. | C (needs a toolchain and libc headers; the owner's hook already exists in Zig); the Go child `dmzd dns-hook` (a Go runtime start per event, the cost Q-DNS-10 removes). It stays in the tree as the oracle of the differential test (`internal/dnsnames/hookzig_test.go`) and a diagnostic command, never as a runtime fallback. |

**Zig in the package images (checked 2026-11-16).** The hook needs exactly Zig 0.17.x (`hook/kea-leaselink/build.zig`). Where it comes from, per image:
- **Arch** (`Dockerfile.arch`): the `zig` package of pacman. Not pinned: a newer Zig in the Arch repository breaks the hook build until the hook is moved. Watch for it.
- **Debian** (trixie and sid): no `zig` package in the archive (packages.debian.org answers "Error" for both).
- **Ubuntu** (noble 24.04): no `zig` package; resolute ships one, a version this check did not read. The image is noble.
- **Fedora** 43, 44, 45: `zig` 0.16.0 (packages.fedoraproject.org). **EPEL 9**: 0.16.0 (and 0.15.2 for older EPEL). Neither is 0.17.
- **CentOS Stream 9**: EPEL 9, so 0.16.0.

So the Debian, Ubuntu, Fedora and CentOS images fetch the official 0.17.1 tarball from ziglang.org and check its sha256 (the value in index.json, taken on 2026-11-16) before unpacking. The images are not built here (no working docker): the parts that can be checked here are the shell syntax of the new `RUN` lines and the checksums.
| `zig-ref/` (git-ignored) | a local copy of the Zig **source** tree for reading the standard library while working on the hook. `tools/zig-ref.sh` downloads the latest release source tarball (sha256 checked against `https://ziglang.org/download/index.json`) and unpacks it, never running it. A development convenience only: not needed to build, test or package anything. | reading ziglang.org/documentation or the installed `/usr/lib/zig` |

**Exception packaging (owner, 2026-11-14; written down, not built).** Zig is a hard build dependency of the `dmzd` package, and Kea starts `/usr/share/kea/scripts/kea-leaselink` directly. For an operating system with no Zig
support, a future exception package would install a hook that is the Go `dmzd dns-hook` invoked directly by Kea's `run_script` entry: a different rendered `script` path chosen at packaging or configuration time,
never a runtime chain, with the K2 numbers of the Go child (rig runs 319 and 321) as its known limit. The Debian rules (`DMZD_NO_HOOK=1`) and the RPM spec (`--without hook`) already build a package without the Zig hook for
that case; `dmzctl doctor` then reports AL-DNSN-1 on a node with lease names until the exception hook exists.
