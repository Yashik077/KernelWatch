# KernelWatch

Learning project: an eBPF based runtime monitor / EDR for Linux.

Goal for now: watch process execution and file/network activity from the
kernel, send events to a small Go program and print them.

Plan:

- eBPF programs with tracepoints / kprobes (and LSM hooks if the kernel has
  BPF LSM) for execve, file open/unlink, connect/accept, capabilities and
  module loads
- ring buffer between kernel and user space
- Go collector with a YAML rule engine and a simple anomaly score per pid
- JSON output + a small Python script for summaries
- measure own overhead, be honest about limitations

Notes to self:
- vmlinux.h from bpftool, need BTF on the kernel
- ring buffer needs kernel >= 5.8
