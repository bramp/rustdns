# Rust Project Makefile

.PHONY: all install format format-check analyze test test-ci fix upgrade clean

all: format-check analyze test

install:
	cargo fetch --locked

format:
	cargo fmt --all

format-check:
	cargo fmt --all -- --check

analyze:
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
	cargo test --workspace

test-ci: format-check analyze
	cargo test --workspace --all-features --verbose

fix:
	cargo clippy --workspace --all-targets --all-features --fix --allow-dirty --allow-staged
	cargo fmt --all

upgrade:
	cargo update

clean:
	cargo clean
