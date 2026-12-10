BIN := ./target/release/rmm-watch

.PHONY: build test clippy scan digest status install uninstall

build:
	cargo build --release

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

scan: build
	$(BIN) scan

digest: build
	$(BIN) digest

status: build
	$(BIN) status

install: build
	$(BIN) install-agent

uninstall: build
	$(BIN) uninstall-agent
