SHELL := /bin/sh
RUST_DIR := rust
GO_DIR := go
RUST_BIN := $(RUST_DIR)/target/release/obsidian-core
GO_BIN := $(GO_DIR)/bin/obsidian-ctl
SEED ?= 2026
BIND ?= 127.0.0.1:8443

.PHONY: all build build-rust build-go test test-rust test-go wargame warroom clean

all: build

build: build-rust build-go

build-rust:
	cd $(RUST_DIR) && cargo build --release

build-go:
	mkdir -p $(GO_DIR)/bin
	cd $(GO_DIR) && CGO_ENABLED=0 go build -trimpath -o bin/obsidian-ctl ./cmd/obsidian-ctl

test-rust:
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test --all-targets
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test --doc

test-go: build-rust
	cd $(GO_DIR) && go vet ./...
	cd $(GO_DIR) && OBSIDIAN_CORE_BIN="$(CURDIR)/$(RUST_BIN)" go test -race -cover -count=1 ./...

test: test-rust test-go

wargame: build
	./$(GO_BIN) wargame --engine-bin ./$(RUST_BIN) --seed $(SEED) --stress

warroom: build
	./$(GO_BIN) serve --bind $(BIND) --engine-bin ./$(RUST_BIN)

clean:
	rm -rf $(RUST_DIR)/target $(GO_DIR)/bin *.out $(GO_DIR)/*.out
