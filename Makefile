# redsquad — developer convenience targets.
# Go is required. Builds enforce CGO_ENABLED=0 like the CI does.

GO      ?= go
BIN     := redsquad
OUT     := $(BIN)$(shell go env GOEXE)

.PHONY: all build test vet run headless clean tidy release-dry

all: vet test build

build:
	CGO_ENABLED=0 $(GO) build -o $(OUT) .

test:
	CGO_ENABLED=0 $(GO) test ./...

vet:
	$(GO) vet ./...

tidy:
	$(GO) mod tidy

run: build
	./$(OUT) --demo

headless: build
	./$(OUT) --headless --demo

# Print arsenal inventory without running an engagement.
inv: build
	./$(OUT) -list

release-dry:
	@echo "run goreleaser locally? install from https://goreleaser.com"
	goreleaser --snapshot --clean 2>/dev/null || echo "goreleaser not installed (CI handles releases on tags)"

clean:
	rm -f $(OUT)
