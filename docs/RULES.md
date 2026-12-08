# KernelWatch rules

Rules live in a YAML file (`rules/default.yaml`, or any file passed with
`-rules`). When the file is missing, the binary uses the copy embedded at
build time from `internal/rules/builtin.yaml`. The two files are identical
in the repository; edit `rules/default.yaml` for experiments.

## Schema

```yaml
version: 1
rules:
  - id: KW-101                       # unique, required
    title: short human title         # required
    description: longer explanation  # optional
    severity: high                   # low | medium | high | critical
    score: 80                        # 1..100, added to the process score
    match:                           # all set fields must hold (logical AND)
      type: exec                     # exec|open|create|unlink|connect|accept|cap|module|priv
      comm_in: [nginx, apache2]      # comm is in this list
      comm_not_in: [sudo, su]        # comm is not in this list
      filename_regex: '...'          # regex on exec filename
      path_regex: '...'              # regex on open/create/unlink path
      argv_regex: '...'              # regex on exec argv[0]
      module_regex: '...'            # regex on module name
      port_in: [4444, 1337]          # connect: destination port; accept: local port
      cap_at_least: 21               # cap events: capability number >= N
      ret_eq: 0                      # cap events: return value equals N (0 = granted)
      new_uid: 0                     # priv events: new uid equals N
      uid_not_zero: true             # ignore events from uid 0
```

- Regexes use Go RE2 syntax and are **not anchored**: use `^` and `$`
  yourself. Matching is against the raw field (e.g. full path or filename
  as passed to the syscall).
- `comm` is limited to 15 characters by the kernel (TASK_COMM_LEN - 1).
- Field/type constraints (validated at load time): `ret_eq`, `cap_at_least`
  and `ret_eq` need `type: cap`; `new_uid` needs `type: priv`; `port_in`
  needs `type: connect` or `type: accept`.
- IDs must be unique. The loader fails loudly on a bad rule file: unknown
  type, bad regex, score out of range, duplicate id, missing id/title.

## Bundled rules

| ID | Severity | Score | What it detects |
|---|---|---|---|
| KW-101 | high | 80 | web/PHP/DB process executes a shell, interpreter or download tool (`curl`, `wget`, `nc`, ...) |
| KW-102 | high | 85 | unlink below `/etc`, `/bin`, `/usr/bin`, ... by a process that is not a package manager / system tool |
| KW-103 | medium | 50 | open of `/etc/shadow`, `/etc/sudoers`, `/etc/gshadow`, SSH private keys |
| KW-104 | high | 70 | creation of files in cron/systemd dirs, `ld.so.preload`, `authorized_keys`, `.bashrc` |
| KW-105 | high | 80 | outbound TCP connect to backdoor ports 1337, 4444, 5555, 6666, 9001, 31337 |
| KW-106 | critical | 95 | module loaded with a `comm` that is not modprobe/kmod/insmod/udev (needs no special privileges to *load*, only to *see*) |
| KW-107 | medium | 45 | successful `capable()` check for CAP_SYS_ADMIN (21) or above |
| KW-108 | high | 75 | uid changed to 0 by a process not in the auth/tool set (needs `-lsm`) |
| KW-109 | low | 30 | shell/interpreter unlinks files under `/tmp`, `/var/tmp`, `/dev/shm` |
| KW-110 | medium | 55 | inbound connection accepted by a shell/interpreter process (bind shell) |

## Scoring and alerts

- Every finding adds its `score` to the score of the **pid** that caused the
  event. Points live in a sliding window (`-window`, default 60s): if a
  process is quiet for longer than the window, its old points are discarded.
- When the process score reaches `-threshold` (default 70) an **alert** is
  emitted with the accumulated score and the rule IDs that contributed.
  The score is then reset.
- After an alert, the process is on cooldown (`-cooldown`, default 30s): new
  findings still add points but do not raise another alert until the
  cooldown expires. A noisy process therefore produces at most one alert per
  cooldown interval.
- The process table is capped (`MaxTracked`, 4096). When it is full, stale
  entries are removed first, then the least recently seen ones.
- A single rule can alert alone if its score is >= threshold (KW-101 = 80),
  and low-scoring findings combine (KW-103 50 + KW-109 30 = 80).

Example from the bundled replay trace (pid 2201, nginx):

| time | event | rule | score | state |
|---|---|---|---|---|
| +3.0s | exec `/usr/bin/curl` | KW-101 | +80 | alert (80), reset, cooldown starts |
| +3.1s | connect `198.51.100.23:4444` | KW-105 | +80 | suppressed by cooldown |
| +3.2s | exec `/bin/sh` | KW-101 | +80 | suppressed by cooldown |
| +20.0s | exec `/bin/bash` | KW-101 | +80 | still inside 30s cooldown (last alert +3.0s) |

## Writing a new rule

1. Add the rule to `rules/default.yaml` (or a copy).
2. Check it loads and matches what you expect:
   ```sh
   ./bin/kernelwatch rules -rules my-rules.yaml
   ./bin/kernelwatch replay -trace testdata/trace_attack.jsonl -rules my-rules.yaml
   ```
3. Watch for false positives on benign events in traces: a rule that fires on
   everything raises precision noise. Add `comm_not_in` or tighten the regex.

## Rule ideas (exercises)

- `execve` of a binary in `/tmp` or `/dev/shm` (fileless malware staging).
- `connect` to a non-private address on ports above 1024 from `sshd` or
  `python` children of a web server.
- `open` of `/proc/<pid>/mem` or `/proc/<pid>/maps` by a process that is not
  a debugger (process injection / memory scraping).
- `cap` check for `CAP_SYS_PTRACE` (19) granted to a process whose parent is
  a shell.
