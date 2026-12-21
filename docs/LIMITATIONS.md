# KernelWatch limitations

KernelWatch is a learning project. This file lists what it does **not** do
well or at all, so that its output is not over-trusted.

## Scope and coverage

- **x86_64 first**: the eBPF object is built for the host architecture
  (`-D__TARGET_ARCH_$(ARCH)`), and `PT_REGS_PARM3` / `cap_capable` work on
  x86_64 and arm64. Other architectures are untested.
- **Kernel >= 5.8**: `bpf_ringbuf_output` and `bpf_probe_read_user` need a
  recent kernel; BTF (`CONFIG_DEBUG_INFO_BTF=y`) is required for `vmlinux.h`
  and CO-RE reads. No fallback for perf buffers or older kernels.
- **Not all syscalls are covered**: only `openat`, `unlinkat`, `execve`,
  `connect`, `accept`-style transitions. Missing: `open` (old syscall),
  `openat2`, `creat`, `rename`, `link`, `symlink`, `truncate`, `execveat`,
  `clone`/`fork`, `setuid` via other paths, `sendto`/`recvfrom` for UDP and
  connected-socket data, `io_uring` operations, `memfd_create`, `ptrace`.
- **Network**: TCP only for `accept` (from `TCP_NEW_SYN_RECV`); UDP and raw
  sockets are not seen on accept. `connect` covers AF_INET/AF_INET6 only.
  No packet payloads, no DNS names, no process-to-socket attribution beyond
  the current task.
- **File paths**: read from user memory at syscall entry, so relative paths
  (`./x`, `foo`) and `openat(dirfd, ...)` paths are recorded **as passed**,
  not resolved to absolute paths. Symlinks and mount namespaces are not
  resolved. A rule regex written for `/etc/shadow` will not match
  `../../etc/shadow`.
- **exec argv**: only `argv[0]` is recorded, capped at 191 bytes; other
  arguments are not available. Command lines with meaningful flags are
  therefore invisible.
- **Module load**: `module_load` fires *after* the module is loaded; the LSM
  hook could block it, this tool only observes.
- **cap_capable pairing**: `pending_caps` is a per-pid hash map with one
  entry. Nested or concurrent `capable()` checks in threads of the same
  process can overwrite or consume each other's entry, producing a missing
  or mismatched `cap` event. `cap` events also fire for *denied* checks
  (`ret = -EPERM`) — the rules filter on `ret_eq: 0`.
- **LSM probe**: `lsm/task_fix_setuid` only attaches if the kernel has
  `CONFIG_BPF_LSM=y` and `bpf` in the LSM list. Returning 0 means it never
  blocks anything. KernelWatch is not an enforcement tool.
- **No container/cgroup attribution**: events are not tagged with cgroup id,
  container id, or mount namespace. Multi-tenant hosts will mix containers.

## Detection quality

- **Heuristics, not behaviour models**: 10 small rules with hand-written
  thresholds. No baselining, no ML, no sequence detection across events
  beyond the per-pid score window. Trivially bypassed by renaming binaries,
  using `/proc/self/fd`, living-off-the-land binaries not listed, or
  splitting actions across processes.
- **Accuracy numbers are from one synthetic trace**: `precision=0.92`,
  `recall=1.00` on `testdata/trace_attack.jsonl` only shows the pipeline
  works on that file. It says little about real hosts.
- **`comm` spoofing**: `comm` is set by the process itself and can be changed
  with `prctl(PR_SET_NAME)`; rules that rely on `comm_not_in` lists are
  bypassable.
- **Scoring is per-pid, not per-tree**: a parent that drops privileges or a
  child that is forked before the alert get separate score tables.

## Reliability and performance

- **Ring buffer overflow**: if the reader cannot keep up, samples are
  dropped by the kernel silently. KernelWatch counts decode errors but not
  lost samples (the ring buffer API used here does not report a drop count).
- **Overhead metrics are partial**: CPU% and RSS measure the Go collector
  process (via `/proc/self`). The time the kernel spends inside the eBPF
  programs is **not** included. Measure that separately with `bpftool prog
  show` run-time fields or `perf`, if needed.
- **Root required**: attaching tracepoints/kprobes as an unprivileged user is
  rejected; there is no fine-grained capability mode yet (`CAP_BPF` etc. are
  not tested).
- **Not hardened**: no privilege separation between loader and rule engine,
  no pinning of maps/programs, no graceful reload of rules (changing rules
  needs a restart), output files have no rotation, and the JSON writer can
  block the collector if the target file is on a slow disk or a pipe that
  nobody reads.
- **No tests of the live path in CI**: unit tests and replay run anywhere,
  but attaching the eBPF programs needs a privileged Linux VM. The repository
  includes no such VM setup, only instructions in `docs/TESTING.md`.
