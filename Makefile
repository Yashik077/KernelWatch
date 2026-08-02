VMLINUX := ebpf/vmlinux.h
BPF_OBJ := ebpf/kernelwatch.bpf.o

$(VMLINUX):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_OBJ): ebpf/hello.bpf.c $(VMLINUX)
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Iebpf -c $< -o $@

clean:
	rm -f $(BPF_OBJ) $(VMLINUX)
