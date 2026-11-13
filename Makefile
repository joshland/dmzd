.PHONY: build test check golden-update check-provider vuln golden packages package-arch package-debian package-ubuntu package-fedora package-centos

build:
	go build ./...

test:
	go test -race ./...

check-provider:
	cd terraform && go vet ./... && go test ./...

check:
	@out="$$(git ls-files "*.go" | xargs gofmt -l)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go tool staticcheck ./...
	python3 tools/specgate.py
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
