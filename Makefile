.PHONY: build test check check-provider testmap vuln golden sync-reference packages package-arch package-debian package-ubuntu package-fedora package-centos

build:
	go build ./...

test:
	go test -race ./...

testmap:
	python3 tools/testmap.py >/dev/null

check-provider:
	cd terraform && go vet ./... && go test ./...

check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	go tool staticcheck ./...
	python3 tools/specgate.py
	go test -race ./...

vuln:
	go tool govulncheck ./...

golden:
	go test -run Golden -v ./...

sync-reference:
	FORMULA="$(FORMULA)" sh tools/sync-reference

packages:
	packaging/build.sh all

package-arch package-debian package-ubuntu package-fedora package-centos:
	packaging/build.sh $(patsubst package-%,%,$@)
