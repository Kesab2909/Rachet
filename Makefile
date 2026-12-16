SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

VERSION ?= 1.0.0-dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/Kesab2909/ratchet/internal/buildinfo.Version=$(VERSION) -X github.com/Kesab2909/ratchet/internal/buildinfo.Commit=$(COMMIT) -X github.com/Kesab2909/ratchet/internal/buildinfo.BuildDate=$(BUILD_DATE)

.PHONY: build test vet lint fuzz proof benchmark release-check release-artifacts install-hooks pre-push-check clean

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
	bash ./proof/run_proof.sh

benchmark: build
	bash ./proof/benchmark.sh

release-check: lint test build proof
	./bin/ratchet version --json

release-artifacts:
	@rm -rf dist && mkdir -p dist
	@ver_no_v="$(patsubst v%,%,$(VERSION))"; \
	for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do \
		os="$${target%/*}"; \
		arch="$${target#*/}"; \
		stage="dist/stage_$${os}_$${arch}"; \
		mkdir -p "$$stage"; \
		bin_name="ratchet"; \
		if [[ "$$os" == "windows" ]]; then bin_name="ratchet.exe"; fi; \
		echo "Building $$os/$$arch..."; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -ldflags="$(LDFLAGS)" -o "$$stage/$$bin_name" ./cmd/ratchet; \
		if [[ "$$os" == "windows" ]]; then \
			archive="ratchet_$${ver_no_v}_$${os}_$${arch}.zip"; \
			if command -v zip >/dev/null 2>&1; then \
				(cd "$$stage" && zip -q "../$$archive" "$$bin_name"); \
			else \
				(cd "$$stage" && python3 -m zipfile -c "../$$archive" "$$bin_name"); \
			fi; \
		else \
			archive="ratchet_$${ver_no_v}_$${os}_$${arch}.tar.gz"; \
			tar -C "$$stage" -czf "dist/$$archive" "$$bin_name"; \
		fi; \
		rm -rf "$$stage"; \
	done; \
	(cd dist && sha256sum *.tar.gz *.zip > SHA256SUMS)
	@echo "Release artifacts written to dist/:"
	@cat dist/SHA256SUMS

install-hooks:
	@hooks_dir="$$(git rev-parse --git-path hooks)"; \
	hook_path="$${hooks_dir}/pre-push"; \
	mkdir -p "$$hooks_dir"; \
	chmod +x scripts/pre-push-hook.sh; \
	if [[ -e "$$hook_path" ]] && ! grep -q '^# ratchet-managed-pre-push$$' "$$hook_path" 2>/dev/null; then \
		if [[ "$${FORCE_HOOKS:-0}" != "1" ]]; then \
			echo "Error: existing custom hook found at $${hook_path}." >&2; \
			echo "Refusing to clobber it. Chain it manually or re-run with FORCE_HOOKS=1." >&2; \
			exit 1; \
		fi; \
	fi; \
	cp scripts/pre-push-hook.sh "$$hook_path"; \
	chmod +x "$$hook_path"; \
	echo "Installed Ratchet pre-push hook to $${hook_path}"

pre-push-check: build
	@chmod +x scripts/pre-push-hook.sh; \
	head_sha="$$(git rev-parse HEAD)"; \
	head_ref="$$(git symbolic-ref -q HEAD || echo refs/heads/HEAD)"; \
	printf '%s %s %s %s\n' "$$head_ref" "$$head_sha" "$$head_ref" "0000000000000000000000000000000000000000" | RATCHET_BIN="./bin/ratchet" ./scripts/pre-push-hook.sh

clean:
	rm -rf bin/ dist/ coverage.out *.prof *.test
