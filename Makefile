ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
VMLINUX := ebpf/vmlinux.h
BPF_OBJ := ebpf/kernelwatch.bpf.o

$(VMLINUX):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

bpf: $(BPF_OBJ)

$(BPF_OBJ): ebpf/kernelwatch.bpf.c ebpf/kernelwatch.h $(VMLINUX)
	clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -Iebpf -c $< -o $@

clean:
	rm -f $(BPF_OBJ) $(VMLINUX)
