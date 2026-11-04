BIN := bin/feenv
VERSION ?= dev

.PHONY: build test vet fmt lint install snapshot

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/feenv/frontend-env-cli/internal/cli.Version=$(VERSION)" -o $(BIN) ./cmd/feenv

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

lint: vet
	@test -z "$$(gofmt -l .)" || (echo "gofmt: files need formatting" && gofmt -l . && exit 1)

install:
	go install -ldflags "-X github.com/feenv/frontend-env-cli/internal/cli.Version=$(VERSION)" ./cmd/feenv

snapshot:
	goreleaser release --snapshot --clean
