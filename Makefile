.PHONY: help fmt fmt-check lint test test-external doc check release package-macos package-linux clean-dist

VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
HOST_ARCH := $(shell uname -m)
DIST_DIR := dist
CARGO_TARGET_DIR ?= target
BIN_NAME := apkrs

ifeq ($(HOST_ARCH),arm64)
	MAC_TARGET := aarch64-apple-darwin
else
	MAC_TARGET := x86_64-apple-darwin
endif

LINUX_TARGET := $(HOST_ARCH)-unknown-linux-gnu

help:
	@echo "apkrs $(VERSION) — build, quality, and packaging targets"
	@echo ""
	@echo "Development & verification:"
	@echo "  make fmt            Format Rust sources with rustfmt"
	@echo "  make fmt-check      Verify formatting without modifying files"
	@echo "  make lint           Run clippy with warnings denied"
	@echo "  make test           Run unit, parity, and CLI integration tests"
	@echo "  make test-external  Run ignored large-APK corpus tests (requires APKTOOL_TEST_RESOURCES)"
	@echo "  make doc            Build documentation with warnings denied"
	@echo "  make check          Run full CI check suite (fmt, lint, test, doc, CLI smoke checks)"
	@echo ""
	@echo "Delivery & packaging:"
	@echo "  make release        Build optimized release binary ($(CARGO_TARGET_DIR)/release/$(BIN_NAME))"
	@echo "  make package-macos  Build macOS CLI .tar.gz and SHA256SUMS.txt"
	@echo "  make package-linux  Build Linux CLI .tar.gz and SHA256SUMS.txt"
	@echo "  make clean-dist     Remove $(DIST_DIR)/ packaging output"

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --all-targets --locked -- -D warnings

test:
	cargo test --locked

test-external:
	cargo test --locked -- --ignored

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked

check: fmt-check lint test doc
	cargo run --locked -- --version
	cargo run --locked -- --help >/dev/null

release:
	cargo build --release --locked

package-macos: release
	@rm -rf "$(DIST_DIR)/cli-stage"
	@rm -f "$(DIST_DIR)/$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET).tar.gz"
	@mkdir -p "$(DIST_DIR)/cli-stage/$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET)"
	@cp "$(CARGO_TARGET_DIR)/release/$(BIN_NAME)" "$(DIST_DIR)/cli-stage/$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET)/$(BIN_NAME)"
	@chmod +x "$(DIST_DIR)/cli-stage/$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET)/$(BIN_NAME)"
	@cp LICENSE NOTICE README.md "$(DIST_DIR)/cli-stage/$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET)/"
	@tar -C "$(DIST_DIR)/cli-stage" -czf "$(DIST_DIR)/$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET).tar.gz" "$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET)"
	@rm -rf "$(DIST_DIR)/cli-stage"
	@(cd "$(DIST_DIR)" && shasum -a 256 "$(BIN_NAME)-v$(VERSION)-$(MAC_TARGET).tar.gz" > SHA256SUMS.txt)
	@echo "Packaged macOS release artifact in $(DIST_DIR)/:"
	@ls -lh "$(DIST_DIR)"

package-linux: release
	@rm -rf "$(DIST_DIR)/linux-stage"
	@rm -f "$(DIST_DIR)/$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET).tar.gz"
	@mkdir -p "$(DIST_DIR)/linux-stage/$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET)"
	@cp "$(CARGO_TARGET_DIR)/release/$(BIN_NAME)" "$(DIST_DIR)/linux-stage/$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET)/$(BIN_NAME)"
	@chmod +x "$(DIST_DIR)/linux-stage/$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET)/$(BIN_NAME)"
	@cp LICENSE NOTICE README.md "$(DIST_DIR)/linux-stage/$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET)/"
	@tar -C "$(DIST_DIR)/linux-stage" -czf "$(DIST_DIR)/$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET).tar.gz" "$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET)"
	@rm -rf "$(DIST_DIR)/linux-stage"
	@(cd "$(DIST_DIR)" && sha256sum "$(BIN_NAME)-v$(VERSION)-$(LINUX_TARGET).tar.gz" > SHA256SUMS.txt)
	@echo "Packaged Linux release artifact in $(DIST_DIR)/"

clean-dist:
	rm -rf "$(DIST_DIR)"
