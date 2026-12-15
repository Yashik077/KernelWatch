# Changelog

## 0.4.0 - 2026-12-22

- probes: execve, file open/create/unlink, connect/accept, capability checks,
  module load and optional LSM setuid hook
- YAML rule engine with 10 built-in rules, per-pid scoring window and
  alert cooldown
- JSON Lines / text output, overhead stats, replay mode for labelled traces
- Python analyzer (`tools/analyze.py`) with text, JSON and HTML reports
- unit tests, documentation, systemd unit, CI workflow

## 0.3.0 - 2026-11-22

- metrics package: overhead sampler (/proc/self) and accuracy metrics
- replay of recorded traces through the rule engine and scorer

## 0.2.0 - 2026-10-04

- rule engine, per-pid anomaly score, JSONL/text output, first 4 rules

## 0.1.0 - 2026-08-15

- first ring buffer exec event, decoded in go
