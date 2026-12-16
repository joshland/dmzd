.PHONY: uidemo ui ui-check deps index build test check validate hook webbs-wasm golden-update check-provider vuln golden packages package-arch package-debian package-ubuntu package-fedora package-centos

build:
	go build ./...

test:
	go test -race ./...

# The browser migrator of dmzd-webbs (R-WEB-16): the OPNsense migrator compiled to WebAssembly, and the Go runtime shim, embedded by internal/webbs.
# Not in git; run before building dmzd-webbs for a release. Without them the import page says "not in this build".
# The web UI on a pretend box (cmd/dmzd-uidemo, Q-WEB-14): the real API over a fake runner and memory, the page read from disk at each request.
# make uidemo LISTEN=10.77.5.49:8480 EXAMPLE=vip-ha
LISTEN ?= 127.0.0.1:8480
EXAMPLE ?= home
uidemo:
	go run ./cmd/dmzd-uidemo --listen $(LISTEN) --example $(EXAMPLE)

# The web UI alone, for fast cycles on the ui branch: build the demo into bin/, and check only the web pieces
# (the page and its tabs, the login, web users, the demo, the examples it serves). It skips the daemon regression tests:
# `make check` stays the gate before a commit and before a merge to master.
UI_PKGS = ./internal/overview/ ./internal/webauth/ ./internal/ctl/webuser/ ./cmd/dmzd-uidemo/ ./examples/
UI_API_TESTS = 'TestUI|TestSession_|TestHome_'
ui:
	go build -o bin/dmzd-uidemo ./cmd/dmzd-uidemo

ui-check: ui
	@out="$$(gofmt -l internal/api internal/overview internal/webauth internal/ctl/webuser cmd/dmzd-uidemo)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./internal/api/ $(UI_PKGS)
	go tool staticcheck ./internal/api/ $(UI_PKGS)
	python3 tools/specgate.py
	python3 tools/gen-index.py --check
	go test -race $(UI_PKGS)
	go test -race -run $(UI_API_TESTS) ./internal/api/

webbs-wasm:
	GOOS=js GOARCH=wasm go build -ldflags='-s -w' -o internal/webbs/assets/migrate.wasm ./cmd/dmzd-migrate-wasm
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" internal/webbs/assets/wasm_exec.js

check-provider:
	cd terraform && go vet ./... && go test ./...

# The Kea hook (Zig, R-DNSN-13): bin/kea-leaselink. Needs zig (docs/dev/DEPS.md); without it this says so and builds nothing.
hook:
	@if command -v zig >/dev/null 2>&1 && zig version | grep -q '^0\.17\.'; then \
	  mkdir -p bin && cd hook/kea-leaselink && zig build -Doptimize=ReleaseSafe --prefix "$$PWD/../../.zig-out-hook" && cp ../../.zig-out-hook/bin/kea-leaselink ../../bin/kea-leaselink && rm -rf ../../.zig-out-hook; \
	else echo "make hook: Zig 0.17.x is not installed, bin/kea-leaselink is not built (the dmzd package needs it: docs/dev/DEPS.md)"; fi

# Regenerate docs/decision/INDEX.tsv and docs/spec/INDEX.tsv (docs/dev/INDEXES.md); `make check` fails when they are stale.
index:
	python3 tools/gen-index.py

check:
	@out="$$(git ls-files "*.go" | xargs gofmt -l)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go tool staticcheck ./...
	python3 tools/specgate.py
	python3 tools/gen-index.py --check
	@if command -v zig >/dev/null 2>&1 && zig version | grep -q '^0\.17\.'; then $(MAKE) --no-print-directory hook && (cd hook/kea-leaselink && zig build test); else echo "check: Zig 0.17.x not installed, the Zig hook tests and its differential test are skipped"; fi
	python3 -m pytest -q tests
	go test -race ./...

# The fast path for configuration changes (owner, 2026-11-24): the validator, its regression corpus (internal/validate/testdata/regress), the owner's
# error goldens (reference/golden_errors), the rendered goldens and the migrators. Seconds, not minutes; `make check` runs all of it too.
validate:
	go test ./internal/validate/ ./internal/config/ ./internal/golden/ ./internal/migrate/... ./internal/ctl/migrate/... ./internal/ctl/ha/

vuln:
	go tool govulncheck ./...

deps:
	python3 tools/deps-check.py

golden:
	go test -run Golden -v ./...

# Rewrite reference/golden/ from dmzd's renderer; review `git status reference/golden` against the change you predicted (CLAUDE.md).
golden-update:
	GOLDEN_UPDATE=1 go test -run TestGoldenRender -v ./internal/golden/ | grep -E 'golden (updated|removed|directory created)' || true

packages:
	packaging/build.sh all

package-arch package-debian package-ubuntu package-fedora package-centos:
	packaging/build.sh $(patsubst package-%,%,$@)
