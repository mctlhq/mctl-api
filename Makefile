VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS  = -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build build-api build-mcp run run-mcp test test-collab-e2e clean fmt

build: build-api build-mcp

build-api:
	go build $(LDFLAGS) -o bin/mctl-api ./cmd/api

build-mcp:
	go build $(LDFLAGS) -o bin/mctl-mcp ./cmd/mcp

run: build-api
	GITOPS_LOCAL_PATH=../mctl-gitops bin/mctl-api

run-mcp: build-mcp
	MCTL_API_URL=http://localhost:8080 bin/mctl-mcp

# -p 1: the Postgres-backed tests of several packages share one
# TEST_DATABASE_URL and wipe tables in setup/cleanup, so package test
# binaries must not run in parallel (same reason as validate.yml).
test:
	go test -p 1 ./... -v

# Agent Connect end-to-end run (mctl-api#1245): needs TEST_DATABASE_URL, and
# with COLLAB_E2E_REQUIRE_DB=1 a missing database fails the Postgres-backed
# collaboration tests instead of skipping them.
test-collab-e2e:
	# internal/collab names its store tests TestPG*, so it runs without -run;
	# a pattern here would match none of them and pass with "no tests to run".
	COLLAB_E2E_REQUIRE_DB=1 go test -p 1 -count=1 -v ./internal/collab
	COLLAB_E2E_REQUIRE_DB=1 go test -p 1 -count=1 -v ./cmd/api ./internal/api ./internal/mcp -run 'Collab|Connect'

clean:
	rm -rf bin/

fmt:
	go fmt ./...
	goimports -w .
