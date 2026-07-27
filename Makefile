BINARY := snyk-match-projects
VERSION ?= dev

.PHONY: build test lint fmt vet clean

build:
	go build -ldflags "-X github.com/snyk/delete-deactivate-matching-snyk-projects/internal/cli.Version=$(VERSION)" \
		-o bin/$(BINARY) ./cmd/snyk-match-projects

test:
	go test ./...

fmt:
	go fmt ./...

vet: fmt
	go vet ./...

lint: vet
	@command -v golangci-lint >/dev/null 2>&1 || { \
		echo "golangci-lint not installed:"; \
		echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.9.0"; \
		exit 1; \
	}
	golangci-lint run ./...

clean:
	rm -rf bin/ dist/
