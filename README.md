# KernelWatch

Educational eBPF runtime monitor / EDR prototype for Linux.

## Build (rough)

```sh
make                  # builds ebpf/kernelwatch.bpf.o and bin/kernelwatch
sudo ./bin/kernelwatch run -rules rules/default.yaml -format text
sudo ./bin/kernelwatch run -format json -out /tmp/kw.jsonl
```

Flags: `-obj`, `-rules`, `-format json|text`, `-out`, `-threshold`, `-window`,
`-stats-interval`.

Needs clang, bpftool, libbpf-dev, Go 1.24+ and root. Kernel 5.8+ with BTF.
Tested only on my VM (kernel 6.8).

## Status

- exec, open, unlink, connect, accept events
- capability and module probes
- 4 starter rules in rules/default.yaml, per-pid score

Kernelwacth is a prototype, do not run it on machines you care about.
