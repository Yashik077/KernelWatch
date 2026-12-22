# KernelWatch - educational eBPF EDR
#
# Targets:
#   make            build the eBPF object and the Go binary
#   make bpf        compile ebpf/kernelwatch.bpf.c -> ebpf/kernelwatch.bpf.o
#   make binary     compile the Go binary -> bin/kernelwatch
#   make test       run the unit tests (no root, no kernel needed)
#   make replay     replay the bundled attack trace with the default rules
#   make run        run the live collector (needs root)
#   make clean      remove build artifacts
#
# Requirements for `make bpf`:
#   clang, bpftool, libbpf-dev (headers in /usr/include/bpf), kernel BTF in /sys/kernel/btf/vmlinux

OUT          := bin/kernelwatch
BPF_OBJ      := ebpf/kernelwatch.bpf.o
VMLINUX      := ebpf/vmlinux.h
ARCH         := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/' -e 's/riscv64/riscv/')
BPF_CFLAGS   := -O2 -g -Wall -Werror -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) -Iebpf
GO           ?= go
TRACE        ?= testdata/trace_attack.jsonl
RULES        ?= rules/default.yaml

.PHONY: all bpf binary test replay run clean fmt vet

all: bpf binary

$(VMLINUX):
	@if [ ! -f /sys/kernel/btf/vmlinux ]; then \
		echo "error: /sys/kernel/btf/vmlinux not found (kernel needs CONFIG_DEBUG_INFO_BTF=y)"; \
		exit 1; \
	fi
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@
	@echo "generated $@ ($(ARCH))"

bpf: $(BPF_OBJ)

$(BPF_OBJ): ebpf/kernelwatch.bpf.c ebpf/kernelwatch.h $(VMLINUX)
	clang $(BPF_CFLAGS) -c ebpf/kernelwatch.bpf.c -o $@
	@echo "built $@"

binary:
	@mkdir -p bin
	$(GO) build -trimpath -o $(OUT) ./cmd/kernelwatch
	@echo "built $(OUT)"

test:
	$(GO) test ./...

replay: binary
	$(OUT) replay -trace $(TRACE) -rules $(RULES) -format text -out /dev/stdout

run: all
	sudo $(OUT) run -obj $(BPF_OBJ) -rules $(RULES)

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin $(BPF_OBJ) $(VMLINUX)
