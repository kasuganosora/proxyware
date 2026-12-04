GO ?= go
export GOWORK ?= off

BINARY := proxyware
DIST := dist
PLATFORMS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64

.PHONY: build test check cross lint clean

build:
	$(GO) build -o $(DIST)/$(BINARY) .

test:
	$(GO) test -count=1 ./capture/ .
	$(GO) test -race -count=1 ./capture/ .

check: build
	./$(DIST)/$(BINARY) -check -no-selftest

# The GUI needs a windowing backend, so non-macOS builds are documented and
# verified with -headless. Every target is compiled here to catch build-tag
# and platform-specific regressions.
cross:
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; out=$(DIST)/$(BINARY)-$$os-$$arch; \
		if [ "$$os" = "windows" ]; then out=$$out.exe; fi; \
		echo "building $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GO) build -o $$out . || exit 1; \
	done

clean:
	rm -rf $(DIST)
