# KernelWatch architecture

KernelWatch has two halves: eBPF programs in the kernel that collect events,
and a Go user-space process that decodes, evaluates and reports them.

```
┌──────────────────────────── kernel ─────────────────────────────┐
│  tracepoints            kprobes              LSM (optional)      │
│  sys_enter_execve       cap_capable entry    task_fix_setuid     │
│  sys_enter_openat       cap_capable exit                         │
│  sys_enter_unlinkat                                              │
│  sys_enter_connect                                               │
│  inet_sock_set_state                                             │
│  module_load                                                     │
│        │                  │                      │               │
│        └──────── bpf_ringbuf_output ─────────────┘               │
│                          │                                       │
│                 BPF_MAP_TYPE_RINGBUF "events" (8 MiB)            │
└──────────────────────────┼───────────────────────────────────────┘
                           │ mmap + poll
┌──────────────────────────┼──────── user space (Go) ──────────────┐
│  internal/loader          ▼                                      │
│  ringbuf.Reader ──► events.Decode ──► events.Event               │
│                                         │                        │
│              ┌──────────────────────────┼──────────────────┐     │
│              ▼                          ▼                  ▼     │
│      internal/rules             internal/score      internal/output
│      Match(event) → findings    points per pid       JSONL / text
│                                 → alerts             events, alerts, stats
│  metrics.Sampler ──► stats record (events/s, CPU %, RSS)         │
└──────────────────────────────────────────────────────────────────┘
```

## eBPF programs (`ebpf/kernelwatch.bpf.c`)

All programs share the event header `struct kw_hdr` (type, pid, ppid, uid,
timestamp, ret, flags) and write fixed-size structs to the `events` ring
buffer. The structs are defined in `ebpf/kernelwatch.h`; the matching decoder
layout is in `internal/events/events.go`. **Changing one without the other
breaks decoding** — the size constants in both files must stay in sync.

| Program | Section | Event struct | Notes |
|---|---|---|---|
| `trace_enter_execve` | `tracepoint/syscalls/sys_enter_execve` | `kw_exec_event` (368 B) | comm, filename, argv[0] read with `bpf_probe_read_user_str` |
| `trace_enter_openat` | `tracepoint/syscalls/sys_enter_openat` | `kw_file_event` (304 B) | type is `create` when `O_CREAT` is set in the flags, else `open`; flags kept in `hdr.flags` |
| `trace_enter_unlinkat` | `tracepoint/syscalls/sys_enter_unlinkat` | `kw_file_event` | path from `args[1]` |
| `trace_enter_connect` | `tracepoint/syscalls/sys_enter_connect` | `kw_net_event` (72 B) | reads `sockaddr_in` / `sockaddr_in6` from user memory; AF_UNIX etc. are skipped |
| `trace_inet_sock_set_state` | `tracepoint/sock/inet_sock_set_state` | `kw_net_event` | only `newstate == TCP_NEW_SYN_RECV`; peer address in `addr`, local port in `port` |
| `kprobe_cap_capable` | `kprobe/cap_capable` | — | stores the requested capability in `pending_caps[pid]` |
| `kretprobe_cap_capable` | `kretprobe/cap_capable` | `kw_cap_event` (56 B) | adds the return value of `cap_capable`, emits, removes the map entry |
| `trace_module_load` | `tracepoint/module:module_load` | `kw_module_event` (104 B) | module name and taint flags |
| `lsm_task_fix_setuid` | `lsm/task_fix_setuid` | `kw_priv_event` (56 B) | optional, always returns 0 (observe only) |

Details worth knowing:

- **Parent pid** comes from a CO-RE read `task->real_parent->tgid` via
  `bpf_get_current_task()`. That is why the project needs a kernel with BTF.
- **Timestamps** are `bpf_ktime_get_ns()` (monotonic, nanoseconds since
  boot). The loader reads `CLOCK_REALTIME - CLOCK_MONOTONIC` once at start
  and adds that boot time to every event, so JSON timestamps are wall clock.
- **Ring buffer** is `BPF_MAP_TYPE_RINGBUF`, 8 MiB by default
  (`-ring-kb` resizes it before load). A sample costs 56–368 bytes.
- **Capability pair**: `cap_capable()` is the commoncap hook behind every
  `capable()` check. The kprobe stores the capability, the kretprobe looks it
  up and emits one event per check with the result (0 = granted).

## Loader (`internal/loader`)

Linux-only (`//go:build linux`), built on `github.com/cilium/ebpf`.

1. `ebpf.LoadCollectionSpec(obj)` parses the ELF; optionally resizes the
   `events` map.
2. `ebpf.NewCollection(spec)` loads maps and programs into the kernel.
3. Each program is attached from the table in `loader.go`: tracepoints via
   `link.Tracepoint`, kprobes via `link.Kprobe` / `link.Kretprobe`.
4. The optional LSM program is attached with `link.AttachLSM` only if
   `/sys/kernel/security/lsm` contains `bpf`.
5. `ringbuf.NewReader(coll.Maps["events"])` is wrapped by `Collector.Read()`,
   which blocks for the next sample, decodes it, converts the timestamp and
   skips bad samples (counted as decode errors).
6. `Close()` closes the reader, detaches all links in reverse order and closes
   the collection.

`New()` refuses to run without root (`os.Geteuid() != 0`) and prints a hint.

## Detection pipeline

For every event the collector loop in `cmd/kernelwatch/run_linux.go`:

1. `engine.Match(ev)` — every rule whose conditions all hold produces a
   `Finding` (rule id, severity, score, pid, comm, details).
2. The event + findings go to the output writer.
3. `scorer.Observe(ev, findings)` adds the finding scores to the process
   score. Points expire after the window, alerts are rate limited by the
   cooldown, and the process table is bounded (`MaxTracked`).
4. Alerts go to the output writer.

Replay (`internal/replay`) drives the same engine and scorer from a JSONL
trace, which is how accuracy is measured without a kernel.

## Output and reporting

- `internal/output` writes `event`, `alert` and `stats` records as JSON
  Lines or as text lines. JSON mode embeds the full event next to findings
  and alerts so a file is self-contained.
- `tools/analyze.py` reads JSONL and prints a summary; `--html` writes a
  standalone report with simple CSS bar charts; `--json` writes the summary
  as JSON.

## Package map

| Package | Depends on | Purpose |
|---|---|---|
| `internal/events` | stdlib | event model, binary decode, JSON |
| `internal/rules` | events, yaml | rule parsing, validation, matching |
| `internal/score` | events, rules | anomaly scoring, alerts |
| `internal/metrics` | stdlib | overhead sampler, accuracy |
| `internal/output` | events, rules, score, metrics | record writers |
| `internal/replay` | events, rules, score, metrics, output | trace replay |
| `internal/loader` | cilium/ebpf, x/sys/unix, events | eBPF loading (Linux) |
| `cmd/kernelwatch` | all of the above | CLI |
