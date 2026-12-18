# KernelWatch

KernelWatch is an **educational eBPF EDR** (endpoint detection and response)
prototype for Linux. It watches what processes on a machine actually do —
exec, file access, network connections, capability checks, module loads —
turns those kernel events into findings and alerts, and reports its own
overhead.

It is built for learning how eBPF security tooling works. It is **not** a
production EDR: it is loud, it has no tamper protection, and its detections
are simple heuristics. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

```
 process events (kernel)            user space (Go)
 ┌────────────────────────┐   ring  ┌────────────────────────────────────────┐
 │ tracepoints / kprobes  │  buffer │ decode → rule engine → anomaly score   │
 │ / optional LSM hook    │ ──────► │ → JSONL / text output → stats & alerts │
 └────────────────────────┘         └────────────────────────────────────────┘
```

## What it monitors

| Probe | Where | Event |
|---|---|---|
| process execution | tracepoint `syscalls:sys_enter_execve` | `exec` (comm, filename, argv[0]) |
| file open / create | tracepoint `syscalls:sys_enter_openat` | `open`, `create` (O_CREAT set) |
| file unlink | tracepoint `syscalls:sys_enter_unlinkat` | `unlink` |
| outbound connect | tracepoint `syscalls:sys_enter_connect` | `connect` (IPv4/IPv6, port) |
| inbound accept | tracepoint `sock:inet_sock_set_state` (TCP_NEW_SYN_RECV) | `accept` (peer addr, local port) |
| capability checks | kprobe + kretprobe on `cap_capable` | `cap` (capability, return value) |
| module loading | tracepoint `module:module_load` | `module` (name, taint) |
| uid change (optional) | LSM hook `lsm/task_fix_setuid` | `priv` (old uid, new uid) |

The LSM probe is experimental and only attaches when the kernel boots with
BPF LSM enabled (`CONFIG_BPF_LSM=y`, `lsm=...,bpf`). Everything else works
on a stock recent kernel.

## Repository layout

```
ebpf/              eBPF C programs (kernelwatch.bpf.c, kernelwatch.h)
cmd/kernelwatch/   CLI: run, replay, rules, version
internal/events/   event model + binary decoder for ring buffer samples
internal/loader/   libbpf-style loader via cilium/ebpf (Linux only)
internal/rules/    YAML rule engine + built-in rules (builtin.yaml)
internal/score/    per-process anomaly score, window + cooldown, alerts
internal/metrics/  overhead sampler (/proc/self) and accuracy (TP/FP/FN/TN)
internal/replay/   replay of recorded JSONL traces (works on any OS)
internal/output/   JSON Lines and text writers
rules/default.yaml editable copy of the built-in rules
testdata/          labelled attack trace used by replay and tests
tools/analyze.py   summary / HTML report from JSONL output (Python stdlib)
docs/              architecture, rule schema, limitations, testing
deploy/            systemd unit
```

## Requirements

- Linux kernel **5.8 or newer** with BTF (`CONFIG_DEBUG_INFO_BTF=y`) — for
  `bpf_ringbuf_output`, tracepoints and CO-RE reads
- `clang`, `bpftool`, `libbpf-dev` (headers `<bpf/bpf_helpers.h>` etc.)
  to build the eBPF object
- Go 1.24+ to build the user-space binary
- root (or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN` on kernels >= 5.8)
  to attach the probes
- Python 3.9+ only for `tools/analyze.py` (optional)

Ubuntu / Debian:

```sh
sudo apt install clang llvm bpftool libbpf-dev linux-headers-$(uname -r) golang
```

Fedora:

```sh
sudo dnf install clang bpftool libbpf-devel kernel-devel golang
```

## Build

```sh
make            # builds ebpf/kernelwatch.bpf.o and bin/kernelwatch
make bpf        # only the eBPF object (generates ebpf/vmlinux.h with bpftool)
make binary     # only the Go binary
make test       # unit tests (no root, no kernel needed)
```

`make bpf` runs `bpftool btf dump file /sys/kernel/btf/vmlinux format c`
to produce `ebpf/vmlinux.h`. That file and the `.o` object are build
artifacts and are not committed.

## Run

Live collector (needs root):

```sh
sudo ./bin/kernelwatch run -obj ebpf/kernelwatch.bpf.o -format text
```

Useful flags:

```
-obj PATH            eBPF object (default ebpf/kernelwatch.bpf.o)
-rules PATH          rule file (default rules/default.yaml, fallback: built-in)
-format json|text    output format (default json)
-out PATH            output file, "-" = stdout (default -)
-duration 30s        stop after this time (default: run until Ctrl-C)
-lsm                 also attach the optional task_fix_setuid LSM probe
-ring-kb N           override ring buffer size (default 8192 KiB)
-threshold N         alert score threshold (default 70)
-window DURATION     score accumulation window (default 60s)
-cooldown DURATION   minimum time between alerts per pid (default 30s)
-stats-interval D    overhead stats interval, 0 = off (default 5s)
-stats-out PATH      also write stats records to this JSONL file
-events=false        write only findings and alerts, not every event
```

Example: watch for 30 seconds, write JSONL, then analyse it:

```sh
sudo ./bin/kernelwatch run -format json -out /tmp/kw.jsonl -duration 30s -stats-out /tmp/kw-stats.jsonl
python3 tools/analyze.py /tmp/kw.jsonl --html /tmp/kw-report.html
```

While it runs, try something that should alert (in a second terminal):

```sh
sudo sh -c 'insmod /path/to/any.ko' 2>/dev/null   # KW-106 / KW-107
python3 -c 'import socket; s=socket.socket(); s.connect(("127.0.0.1", 4444))'  # KW-105
```

## Replay mode (no root, any OS)

Replay feeds a recorded JSONL event trace through the same rule engine and
scorer. It is the easiest way to see the detection logic, and it powers the
accuracy numbers:

```sh
./bin/kernelwatch replay -trace testdata/trace_attack.jsonl -format text -out /tmp/replay.txt
./bin/kernelwatch replay -format json -out /tmp/replay.jsonl
python3 tools/analyze.py /tmp/replay.jsonl --html /tmp/replay.html
```

The bundled trace has 23 events (11 malicious, 12 benign) and is labelled
with `"label":"malicious"` or `"label":"benign"`:

```
replay: 23 events, 3 alerts, 0.00 seconds
rule hits: KW-101=3 KW-103=1 KW-104=1 KW-105=1 KW-106=1 KW-107=1 KW-108=1 KW-109=2 KW-110=1
accuracy on 23 labelled events: precision=0.92 recall=1.00 f1=0.96 (tp=11 fp=1 fn=0 tn=11)
```

The one false positive is `python3` removing a file under `/tmp` (KW-109) —
realistic noise for a path-based rule.

## Rules

`./bin/kernelwatch rules` lists the rules. `./bin/kernelwatch rules -rules my.yaml -format json`
prints a machine readable version. See [docs/RULES.md](docs/RULES.md) for the
schema. A rule looks like this:

```yaml
  - id: KW-101
    title: shell or interpreter spawned by a network service
    severity: high
    score: 80
    match:
      type: exec
      comm_in: [nginx, apache2, httpd, php-fpm]
      filename_regex: '(^|/)(sh|bash|dash|python3?|perl|nc|curl|wget)$'
```

Findings add `score` points to the process (pid). Points expire after the
window; crossing the threshold raises an alert and starts a cooldown.
See docs/RULES.md for the table of bundled rules and examples.

## Metrics

- **Overhead**: every `-stats-interval`, KernelWatch reads
  `/proc/self/stat` and `/proc/self/statm` and writes a `stats` record:
  events/s, collector CPU %, RSS, decode errors. This measures the
  user-space collector, not the in-kernel eBPF time (see limitations).
- **Detection accuracy**: on labelled traces, replay computes
  precision / recall / F1 from TP/FP/FN/TN, overall per event and per rule.
  The same numbers are recomputed by `tools/analyze.py`.

## Output format

JSON Lines records, one per line (`-out -` writes to stdout):

```json
{"kind":"event","event":{"type":"exec","ts_ns":1793700003000000000,"pid":2201,"ppid":1,"uid":33,"comm":"nginx","filename":"/usr/bin/curl","argv":"curl","label":"malicious"},"findings":[{"rule_id":"KW-101",...}]}
{"kind":"alert","event":{...},"alert":{"ts_ns":...,"pid":2201,"comm":"nginx","score":80,"severity":"high","rules":["KW-101"],...}}
{"kind":"stats","stats":{"ts_ns":...,"events_total":120,"events_per_sec":23.5,"cpu_percent":0.8,"rss_kb":9216}}
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data flow, probe details
- [docs/RULES.md](docs/RULES.md) — rule schema, scoring, writing rules
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) — what KernelWatch does not do
- [docs/TESTING.md](docs/TESTING.md) — unit tests, replay, testing in a VM/Docker

## License

MIT — see [LICENSE](LICENSE).
