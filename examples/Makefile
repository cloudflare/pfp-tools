# Copyright (c) 2026 Cloudflare, Inc.
# Licensed under the Apache 2.0 license found in the LICENSE file or at:
#     https://opensource.org/licenses/Apache-2.0
#
# Build and verify the example programs.
#
#   make            compile every example to BPF and run pfp-verifier on it
#
# Requires clang with the BPF target. On macOS, Apple clang does not include
# the BPF target: install LLVM (for example, `brew install llvm@18`) and run
# `make CLANG=$(brew --prefix llvm@18)/bin/clang`.

CLANG ?= clang
CARGO ?= cargo
HEADERS := ../pfp-headers/include
BUILD := build

# Flags used to compile programs to BPF. These match the flags that Cloudflare
# uses when you upload a program, so code that builds here also builds there.
BPF_CFLAGS ?= -O2 -target bpf -mllvm -bpf-stack-size=8192 -Wall -Werror \
	-fno-gnu-inline-asm -Wformat=2 -Wconversion -Wimplicit-fallthrough \
	-Werror=format-security -nostdlibinc -D__x86_64__ -D__LP64__

EXAMPLES := $(wildcard *.c)
OBJECTS := $(EXAMPLES:%.c=$(BUILD)/%.o)

VERIFIER := ../target/release/pfp-verifier

.PHONY: all verify clean

all: verify

$(VERIFIER):
	$(CARGO) build --release --bin pfp-verifier --manifest-path ../Cargo.toml

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: %.c $(wildcard $(HEADERS)/*.h) | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -I $(HEADERS) -c $< -o $@

verify: $(OBJECTS) $(VERIFIER)
	@for obj in $(OBJECTS); do \
		printf '%s: ' "$$obj"; \
		insns=$$($(VERIFIER) "$$obj") || exit 1; \
		echo "verified, $$insns instructions, $$(wc -c < "$$obj" | tr -d ' ') bytes"; \
	done

clean:
	rm -rf $(BUILD)
