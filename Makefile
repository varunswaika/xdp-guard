# Uses the toolchain in .tools/ when scripts/tools.sh has installed one.
# A git worktree uses its main clone's .tools/.
TOOLS := $(firstword $(wildcard $(CURDIR)/.tools $(abspath $(shell git rev-parse --git-common-dir 2>/dev/null)/../.tools)))
ifneq ($(wildcard $(TOOLS)/cargo/bin/cargo),)
export RUSTUP_HOME := $(TOOLS)/rustup
export PATH := $(TOOLS)/cargo/bin:$(TOOLS)/bin:$(PATH)
endif

CARGO_FLAGS ?= -j2

build:
	cargo build $(CARGO_FLAGS) --release

check:
	cargo test $(CARGO_FLAGS)

lint:
	cargo fmt --all --check
	cargo clippy $(CARGO_FLAGS) --all-targets -- -D warnings
	shellcheck -x scripts/*.sh tests/vm/*.sh

# Needs root: loads the program and runs frames through it.
kernel-test:
	cargo test $(CARGO_FLAGS) --test kernel -- --ignored --test-threads=1

module:
	$(MAKE) -C nf

.PHONY: build check lint kernel-test module
