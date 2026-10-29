# scratch notes

## VM setup
- ubuntu 24.04 cloud image, kernel 6.8, 2 vcpu
- apt install clang llvm bpftool libbpf-dev
- /sys/kernel/btf/vmlinux exists, good

## probe wishlist
- execve -> tracepoint works
- open/unlink -> openat + unlinkat
- connect/accept -> sys_enter_connect + sock:inet_sock_set_state
- capability -> kprobe cap_capable (entry/exit pair)
- module -> module:module_load tracepoint
- lsm/task_fix_setuid -> only if CONFIG_BPF_LSM

## tried
- sock:inet_sock_set_state works, accepts show up as TCP_NEW_SYN_RECV
- sys_enter_open for the old syscall? no tracepoint on 6.x, ignore it

## ring buffer
- 2 MiB ring buffer drops samples during `make -j8` (lots of openat)
  bumped to 8 MiB in the bpf program, -ring-kb overrides from the cli

## todo
- cap_capable: nested capable() calls in one process share the pending_caps
  slot, keep an eye on missing cap events
- write docs/limitations before calling this done
