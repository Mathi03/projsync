BINARY := projsync
PKG := ./cmd/projsync
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint fmt vet clean install run

build:
	go build -ldflags="$(LDFLAGS)" -o $(BINARY) $(PKG)

install:
	go install -ldflags="$(LDFLAGS)" $(PKG)

test:
	go test -race -cover ./...

test-integration:
	go test -race -tags=integration ./test/integration/...

lint:
	golangci-lint run

fmt:
	goimports -w .
	gofmt -s -w .

vet:
	go vet ./...

check: fmt vet lint test

clean:
	rm -f $(BINARY)
	rm -rf dist/

run:
	go run $(PKG) $(ARGS)
