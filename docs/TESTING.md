# Testing KernelWatch

KernelWatch has two test layers: unit/replay tests that need no privileges,
and a live test that needs a Linux machine or VM with eBPF.

## 1. Unit and replay tests (any OS, no root)

```sh
make test
# or: go test ./...
```

What is covered:

| Package | Tests |
|---|---|
| `internal/events` | binary decode of every event type from crafted ring buffer samples, short/unknown samples, JSON round trip |
| `internal/rules` | built-in rule set loads, match/no-match table for all rules, validation errors, custom rule |
| `internal/score` | threshold, window expiry, cooldown, per-pid isolation, table pruning |
| `internal/metrics` | precision/recall/F1 math, zero-division cases, `/proc` sampler with fake proc files |
| `internal/output` | JSONL records, text lines, append mode, concurrent writers |
| `internal/replay` | full replay of `testdata/trace_attack.jsonl`, bad lines skipped, missing trace, summary text |

The tests run on Windows, macOS and Linux. Test failure output shows which
case broke (most tables are named subtests).

Replay demo without writing code:

```sh
go run ./cmd/kernelwatch replay -trace testdata/trace_attack.jsonl -format text -out /tmp/replay.txt
cat /tmp/replay.txt
```

The text output shows `HIT`, `ALERT` and `STATS` lines. `replay` also prints
a summary (events, alerts, rule hits, accuracy) to stderr.

## 2. Analyzer smoke test

```sh
go run ./cmd/kernelwatch replay -format json -out /tmp/replay.jsonl
python3 tools/analyze.py /tmp/replay.jsonl --html /tmp/report.html --json /tmp/summary.json
```

Open `/tmp/report.html` in a browser. The summary should report
`events: 23`, `alerts: 3`, `precision=0.9167` (11 TP, 1 FP, 11 TN, 0 FN).
The `--html` output is a single self-contained file (no network needed).

## 3. Static checks

```sh
go vet ./...
gofmt -l .            # should print nothing
GOOS=linux go build ./...   # cross-compile check for the Linux collector
```

## 4. Live test on Linux with eBPF

Needs root, kernel >= 5.8 with BTF, and the build dependencies from the
README. A throwaway VM (Ubuntu 22.04/24.04 cloud image, QEMU, Multipass,
or a Lima VM on macOS) is the easiest option.

```sh
sudo apt install -y clang llvm bpftool libbpf-dev golang
make
sudo ./bin/kernelwatch run -format text -duration 30s -stats-interval 5s
```

You should see two `kernelwatch: attached 8 probes (trace_enter_execve, ...)`
lines at start and a final `stopped after 30s: N events, M alerts` line.
On a quiet VM, run `ls`, `cat /etc/hostname`, `curl -s https://example.com`
in another terminal to produce events.

To confirm that events arrive and decode, use JSON output and check the
counters:

```sh
sudo ./bin/kernelwatch run -format json -out /tmp/kw.jsonl -duration 10s
tail -1 /tmp/kw.jsonl      # {"kind":"stats","stats":{...,"events_total":...}}
```

`decode_errors` in the stats record must be 0. If it is not, the event
structs in `ebpf/kernelwatch.h` and the decoder in `internal/events` are out
of sync (or the object was built from different headers). If `run` fails
with `operation not permitted`, the kernel lacks a feature or you are not
root. `dmesg | tail` prints the verifier log for rejected programs
(`bpftool prog load ...` gives more detail).

Triggering the bundled rules (each in a second terminal):

| Rule | Command (as root) | Expected event |
|---|---|---|
| KW-105 | `python3 -c 'import socket; s=socket.socket(); s.connect(("127.0.0.1", 4444))'` | `connect` to port 4444 |
| KW-103 | `cat /etc/shadow > /dev/null` | `open` of `/etc/shadow` by `cat` |
| KW-104 | `sudo touch /etc/cron.d/kw-test` | `create` of `/etc/cron.d/kw-test` |
| KW-107 | `sudo python3 -c 'import ctypes; ctypes.CDLL(None).setuid(0)'` is not a cap check; use any `sudo` command and watch `cap` events | `cap` CAP_SYS_ADMIN granted |

The `cap` probe fires for many privileged operations; a `sudo ls` normally
produces several `cap` events (rule KW-107, 45 points, below the alert
threshold alone).

## 5. Optional LSM test

Only on kernels built with `CONFIG_BPF_LSM=y` and booted with
`lsm=...,bpf` (check `cat /sys/kernel/security/lsm`):

```sh
sudo ./bin/kernelwatch run -lsm -format json -out /tmp/kw-lsm.jsonl
# in another terminal
sudo -u nobody true; sudo su -s /bin/sh nobody -c 'id'
grep '"type":"priv"' /tmp/kw-lsm.jsonl | head
```

If the kernel has no BPF LSM, KernelWatch prints
`LSM probe skipped: ...` and continues with the other probes.

## 6. Regression trace for a new rule

1. Record a trace with `-format json -out trace.jsonl` (or write events by
   hand like `testdata/trace_attack.jsonl`).
2. Add `"label":"malicious"` or `"label":"benign"` to the interesting
   events.
3. Run `replay` and check the accuracy block and the per-rule numbers from
   `tools/analyze.py`.
4. Add a case to `internal/rules/rules_test.go` so the rule cannot silently
   break later.
