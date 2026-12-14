SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

VERSION ?= 1.0.0-dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/Kesab2909/ratchet/internal/buildinfo.Version=$(VERSION) -X github.com/Kesab2909/ratchet/internal/buildinfo.Commit=$(COMMIT) -X github.com/Kesab2909/ratchet/internal/buildinfo.BuildDate=$(BUILD_DATE)

.PHONY: build test vet lint fuzz proof release-check clean

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/ratchet ./cmd/ratchet

test:
	CGO_ENABLED=1 go test -race -count=1 ./...

vet:
	CGO_ENABLED=0 go vet ./...

lint:
	@unformatted="$$(gofmt -s -l .)"; \
	if [[ -n "$$unformatted" ]]; then \
		echo "Unformatted Go files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	CGO_ENABLED=0 go vet ./...
	CGO_ENABLED=0 go mod verify

fuzz:
	@found=0; \
	while IFS= read -r file; do \
		pkg="./$$(dirname "$$file")"; \
		while IFS= read -r fn; do \
			found=1; \
			echo "Fuzzing $$fn in $$pkg"; \
			CGO_ENABLED=0 go test -fuzz="^$${fn}$$" -fuzztime=3s "$$pkg"; \
		done < <(grep -oE 'func (Fuzz[[:alnum:]_]+)' "$$file" | awk '{print $$2}'); \
	done < <(find . -name '*_test.go' -not -path './.git/*' | sort); \
	if [[ "$$found" -eq 0 ]]; then \
		echo "No Fuzz* targets found"; \
	fi

proof: build
	./proof/run_proof.sh

release-check: lint test build proof
	./bin/ratchet version --json

clean:
	rm -rf bin/ coverage.out *.prof *.test
