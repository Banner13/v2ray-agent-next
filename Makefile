SHELL := /bin/sh
.PHONY: all web build test integration release
all: build
web:
	npm --prefix web ci --no-audit
	npm --prefix web run build
build: web
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o agent .
test: web
	go vet ./...
	go test -race ./...
integration: build
	./agent --data dist/test-data install xray
	./agent --data dist/test-data install sing-box
	TEST_CORES="$(CURDIR)/dist/test-data/cores" go test -race -count=1 ./...
release: web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/agent-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/agent-linux-arm64 .
	cd dist && sha256sum agent-linux-amd64 agent-linux-arm64 > SHA256SUMS
