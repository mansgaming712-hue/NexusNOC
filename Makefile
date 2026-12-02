# NexusNOC developer tasks. `make help` lists them.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/mansgaming712-hue/nexusnoc/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: help web build run demo test test-web lint vet vuln check docker up demo-up down release sbom clean

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

web: ## Build the web UI into web/dist (embedded by `build`)
	cd web && npm ci --no-audit --no-fund && npm run build

build: web ## Build bin/nexusnoc with the UI embedded
	CGO_ENABLED=0 go build -trimpath -tags timetzdata -ldflags "$(LDFLAGS)" -o bin/nexusnoc ./cmd/nexusnoc

run: build ## Run with real monitoring on :8080 (data in ./data)
	./bin/nexusnoc serve

demo: build ## Run the labelled demo with a local lab on :8080
	NEXUSNOC_DEMO=true ./bin/nexusnoc serve

test: ## Go tests with the race detector
	go test -race -count=1 ./...

e2e: build ## Run browser tests against the embedded production UI
	cd web && npm run test:e2e

test-web: ## Frontend typecheck and unit tests
	cd web && npm run typecheck && npm test

vet: ## go vet
	go vet ./...

lint: vet ## gofmt check and go vet
	@test -z "$$(gofmt -l cmd internal tools web)" || (gofmt -l cmd internal tools web; exit 1)

vuln: ## govulncheck and npm audit
	govulncheck ./...
	cd web && npm audit --omit=dev

check: lint test test-web ## Everything CI runs, except vulnerability scans

docker: ## Build the container image
	docker build -t nexusnoc:local --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) .

up: ## docker compose up (real monitoring on 127.0.0.1:8080)
	docker compose up -d --build

demo-up: ## docker compose demo profile (127.0.0.1:8081)
	docker compose --profile demo up -d --build

down: ## Stop compose services (keeps volumes)
	docker compose --profile demo down

release: web ## Cross-compile release archives, SHA256SUMS and an SBOM into dist/
	./scripts/release.sh "$(VERSION)" "$(LDFLAGS)" $(PLATFORMS)

sbom: ## CycloneDX dependency list for Go and npm, printed to stdout
	./scripts/sbom.sh

clean: ## Remove build output
	go clean
	rm -f bin/nexusnoc
