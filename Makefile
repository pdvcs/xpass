VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BUILD_TIME := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS    := -X github.com/pdvcs/xpass/internal/cli.Version=$(VERSION) -X github.com/pdvcs/xpass/internal/cli.BuildTime=$(BUILD_TIME)

.PHONY: build test cover vet fmt-check vuln check clean

build:
	go build -ldflags "$(LDFLAGS)" -o xpass ./cmd/xpass

test:
	go test ./...

# Per-function coverage summary; open cover.html for the annotated source.
cover:
	go test -coverprofile=cover.out ./...
	go tool cover -func=cover.out
	go tool cover -html=cover.out -o cover.html

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Everything CI runs except vuln (which needs the network).
check: fmt-check vet test

clean:
	rm -f xpass cover.out cover.html
