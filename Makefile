.PHONY: build test check hook golden-update check-provider vuln golden packages package-arch package-debian package-ubuntu package-fedora package-centos

build:
	go build ./...

test:
	go test -race ./...

check-provider:
	cd terraform && go vet ./... && go test ./...

# The Kea hook (Zig, R-DNSN-13): bin/kea-leaselink. Needs zig (docs/DEPS.md); without it this says so and builds nothing.
hook:
	@if command -v zig >/dev/null 2>&1 && zig version | grep -q '^0\.17\.'; then \
	  mkdir -p bin && cd hook/kea-leaselink && zig build -Doptimize=ReleaseSafe --prefix "$$PWD/../../.zig-out-hook" && cp ../../.zig-out-hook/bin/kea-leaselink ../../bin/kea-leaselink && rm -rf ../../.zig-out-hook; \
	else echo "make hook: Zig 0.17.x is not installed, bin/kea-leaselink is not built (the dmzd package needs it: docs/DEPS.md)"; fi

check:
	@out="$$(git ls-files "*.go" | xargs gofmt -l)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go tool staticcheck ./...
	python3 tools/specgate.py
	@if command -v zig >/dev/null 2>&1 && zig version | grep -q '^0\.17\.'; then $(MAKE) --no-print-directory hook && (cd hook/kea-leaselink && zig build test); else echo "check: Zig 0.17.x not installed, the Zig hook tests and its differential test are skipped"; fi
	python3 -m pytest -q tests
	go test -race ./...

vuln:
	go tool govulncheck ./...

golden:
	go test -run Golden -v ./...

# Rewrite reference/golden/ from dmzd's renderer; review `git status reference/golden` against the change you predicted (CLAUDE.md).
golden-update:
	GOLDEN_UPDATE=1 go test -run TestGoldenRender -v ./internal/golden/ | grep -E 'golden (updated|removed)' || true

packages:
	packaging/build.sh all

package-arch package-debian package-ubuntu package-fedora package-centos:
	packaging/build.sh $(patsubst package-%,%,$@)
