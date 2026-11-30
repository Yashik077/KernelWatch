#!/usr/bin/env python3
"""analyze.py - summarise KernelWatch JSONL output.

Reads the JSON Lines written by `kernelwatch run -format json -out FILE` or
`kernelwatch replay -format json -out FILE` and prints a short report:
event counts, rule hits, alerts by severity, top processes, and detection
accuracy when the trace carries "label" fields. With --html it also writes a
small standalone HTML report (no external dependencies, works offline).

Usage:
    python3 tools/analyze.py events.jsonl
    python3 tools/analyze.py events.jsonl --html report.html
    python3 tools/analyze.py events.jsonl --json summary.json

Only the Python standard library is used.
"""

import argparse
import html
import json
import sys
from collections import Counter, defaultdict

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def load(path):
    """Yield one parsed record per non-empty line, or None if a line is bad."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                yield None


def analyse(records):
    stats = {
        "records": 0,
        "events": 0,
        "alerts": 0,
        "bad_lines": 0,
        "event_types": Counter(),
        "rule_hits": Counter(),
        "rule_severity": {},
        "alerts_by_severity": Counter(),
        "alerts_by_rule": Counter(),
        "alerts_by_comm": Counter(),
        "top_comm": Counter(),
        "top_paths": Counter(),
        "top_dests": Counter(),
        "pids": defaultdict(lambda: {"comm": "", "hits": 0, "score": 0, "types": set()}),
        "overhead": [],
        "accuracy": Counter(),
        "labelled": [],
        "rule_severity": {},
    }

    for rec in records:
        if rec is None:
            stats["bad_lines"] += 1
            continue
        stats["records"] += 1
        kind = rec.get("kind")
        ev = rec.get("event") or {}

        if kind == "event":
            stats["events"] += 1
            etype = ev.get("type", "unknown")
            stats["event_types"][etype] += 1
            comm = ev.get("comm", "?")
            stats["top_comm"][comm] += 1
            if ev.get("path"):
                stats["top_paths"][ev["path"]] += 1
            if etype in ("connect", "accept") and ev.get("addr"):
                stats["top_dests"]["%s:%s" % (ev["addr"], ev.get("port", "?"))] += 1

            matched = set()
            for finding in rec.get("findings") or []:
                rid = finding.get("rule_id", "?")
                matched.add(rid)
                stats["rule_hits"][rid] += 1
                stats["rule_severity"][rid] = finding.get("severity", "?")
                pid = str(finding.get("pid", ev.get("pid", "?")))
                info = stats["pids"][pid]
                info["comm"] = finding.get("comm", comm)
                info["hits"] += 1
                info["score"] += int(finding.get("score", 0))
                info["types"].add(etype)

            label = ev.get("label")
            if label in ("malicious", "attack", "benign"):
                actual = label != "benign"
                predicted = bool(matched)
                key = ("tp" if actual else "fp") if predicted else ("fn" if actual else "tn")
                stats["accuracy"][key] += 1
                stats["labelled"].append((actual, matched))

        elif kind == "alert":
            stats["alerts"] += 1
            alert = rec.get("alert") or {}
            stats["alerts_by_severity"][alert.get("severity", "?")] += 1
            stats["alerts_by_comm"][alert.get("comm", "?")] += 1
            for rid in alert.get("rules") or []:
                stats["alerts_by_rule"][rid] += 1

        elif kind == "stats":
            stats["overhead"].append(rec.get("stats") or {})

    # Per-rule accuracy: every labelled event counts for every rule that fired
    # at least once in the file. Rules that never fired are not listed (their
    # recall would be 0 and their precision undefined).
    rule_accuracy = {rid: Counter() for rid in stats["rule_hits"]}
    for actual, matched in stats["labelled"]:
        for rid, acc in rule_accuracy.items():
            hit = rid in matched
            if actual and hit:
                acc["tp"] += 1
            elif actual:
                acc["fn"] += 1
            elif hit:
                acc["fp"] += 1
            else:
                acc["tn"] += 1
    stats["rule_accuracy"] = rule_accuracy
    return stats


def ratio(num, den):
    return (num / den) if den else 0.0


def accuracy_metrics(counts):
    tp, fp, fn, tn = counts["tp"], counts["fp"], counts["fn"], counts["tn"]
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(ratio(tp + tn, tp + fp + fn + tn), 4),
    }


def bar(value, maximum, width=32):
    if maximum <= 0:
        return ""
    filled = int(round(width * value / maximum))
    return "#" * filled


def print_report(stats, out):
    w = out.write
    w("KernelWatch analysis\n")
    w("====================\n")
    w("records: %d  events: %d  alerts: %d  unparsable lines: %d\n\n"
      % (stats["records"], stats["events"], stats["alerts"], stats["bad_lines"]))

    w("Events by type\n--------------\n")
    if stats["event_types"]:
        top = stats["event_types"].most_common()
        maximum = top[0][1]
        for etype, count in top:
            w("  %-10s %6d  %s\n" % (etype, count, bar(count, maximum)))
    else:
        w("  (none)\n")
    w("\n")

    w("Rule hits\n---------\n")
    if stats["rule_hits"]:
        top = stats["rule_hits"].most_common()
        maximum = top[0][1]
        for rid, count in top:
            w("  %-8s %-8s %4d  %s\n" % (rid, stats["rule_severity"].get(rid, "?"), count, bar(count, maximum)))
    else:
        w("  (none)\n")
    w("\n")

    w("Alerts\n------\n")
    if stats["alerts"]:
        w("  by severity: %s\n" % ", ".join(
            "%s=%d" % (sev, stats["alerts_by_severity"][sev]) for sev in SEVERITY_ORDER
            if stats["alerts_by_severity"].get(sev)))
        w("  by process : %s\n" % ", ".join(
            "%s=%d" % (c, n) for c, n in stats["alerts_by_comm"].most_common(8)))
        w("  by rule    : %s\n" % ", ".join(
            "%s=%d" % (r, n) for r, n in stats["alerts_by_rule"].most_common(8)))
    else:
        w("  (none)\n")
    w("\n")

    w("Most active processes (events)\n------------------------------\n")
    for comm, count in stats["top_comm"].most_common(8):
        w("  %-16s %6d\n" % (comm, count))
    w("\n")

    if stats["top_dests"]:
        w("Top network peers\n-----------------\n")
        for dest, count in stats["top_dests"].most_common(6):
            w("  %-24s %6d\n" % (dest, count))
        w("\n")

    if stats["pids"]:
        w("Scored processes (sum of finding points)\n-----------------------------------------\n")
        ranked = sorted(stats["pids"].items(), key=lambda kv: (-kv[1]["score"], kv[0]))
        for pid, info in ranked[:10]:
            w("  pid %-7s %-12s score=%-4d hits=%-3d types=%s\n"
              % (pid, info["comm"], info["score"], info["hits"], ",".join(sorted(info["types"]))))
        w("\n")

    labelled = sum(stats["accuracy"].values())
    w("Detection accuracy\n------------------\n")
    if labelled:
        m = accuracy_metrics(stats["accuracy"])
        w("  labelled events: %d\n" % labelled)
        w("  precision=%.4f recall=%.4f f1=%.4f accuracy=%.4f\n"
          % (m["precision"], m["recall"], m["f1"], m["accuracy"]))
        w("  tp=%d fp=%d fn=%d tn=%d\n" % (m["tp"], m["fp"], m["fn"], m["tn"]))
        w("  per rule (precision/recall/f1):\n")
        for rid in sorted(stats["rule_accuracy"]):
            rm = accuracy_metrics(stats["rule_accuracy"][rid])
            w("    %-8s %.2f / %.2f / %.2f  (tp=%d fp=%d fn=%d)\n"
              % (rid, rm["precision"], rm["recall"], rm["f1"], rm["tp"], rm["fp"], rm["fn"]))
    else:
        w("  no labelled events in this file\n")
    w("\n")

    w("Overhead samples\n----------------\n")
    if stats["overhead"]:
        cpu = [float(s.get("cpu_percent", 0)) for s in stats["overhead"]]
        rss = [int(s.get("rss_kb", 0)) for s in stats["overhead"]]
        eps = [float(s.get("events_per_sec", 0)) for s in stats["overhead"]]
        w("  samples=%d cpu%%: min=%.2f avg=%.2f max=%.2f\n"
          % (len(cpu), min(cpu), sum(cpu) / len(cpu), max(cpu)))
        w("  rss_kb: min=%d max=%d   events/s: avg=%.0f max=%.0f\n"
          % (min(rss), max(rss), sum(eps) / len(eps), max(eps)))
    else:
        w("  no stats records (run with -stats-interval > 0)\n")


def html_report(stats):
    """Build a small standalone HTML report."""
    esc = html.escape

    def table(rows, headers):
        out = ["<table><tr>"]
        out += ["<th>%s</th>" % esc(h) for h in headers]
        out.append("</tr>")
        for row in rows:
            out.append("<tr>" + "".join("<td>%s</td>" % esc(str(c)) for c in row) + "</tr>")
        out.append("</table>")
        return "\n".join(out)

    def barchart(counter, limit=10):
        top = counter.most_common(limit)
        if not top:
            return "<p class='muted'>(none)</p>"
        maximum = top[0][1] or 1
        rows = []
        for name, count in top:
            pct = 100.0 * count / maximum
            rows.append(
                "<div class='barrow'><span class='label'>%s</span>"
                "<span class='track'><span class='fill' style='width:%.1f%%'></span></span>"
                "<span class='num'>%d</span></div>" % (esc(str(name)), pct, count))
        return "\n".join(rows)

    parts = []
    parts.append("""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>KernelWatch report</title>
<style>
 body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:960px;
      color:#1b1f24;background:#fafbfc;line-height:1.45;padding:0 1rem}
 h1{font-size:1.5rem;margin:0 0 .25rem} h2{font-size:1.05rem;margin:2rem 0 .6rem;border-bottom:1px solid #d8dee4;padding-bottom:.25rem}
 .muted{color:#6e7781} .cards{display:flex;gap:1rem;flex-wrap:wrap;margin-top:1rem}
 .card{background:#fff;border:1px solid #d8dee4;border-radius:8px;padding:.8rem 1.1rem;min-width:120px}
 .card .v{font-size:1.5rem;font-weight:600} .card .k{font-size:.8rem;color:#6e7781;text-transform:uppercase;letter-spacing:.04em}
 table{border-collapse:collapse;width:100%;background:#fff;font-size:.9rem}
 th,td{text-align:left;padding:.35rem .6rem;border-bottom:1px solid #eaeef2} th{background:#f4f6f8}
 .barrow{display:flex;align-items:center;gap:.6rem;margin:.25rem 0;font-size:.9rem}
 .label{width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 .track{flex:1;background:#eaeef2;border-radius:4px;height:14px;overflow:hidden}
 .fill{display:block;height:100%;background:#3b6fd4} .num{width:52px;text-align:right;color:#57606a}
 .grid{display:grid;grid-template-columns:1fr 1fr;gap:2rem} @media(max-width:720px){.grid{grid-template-columns:1fr}}
 code{background:#eef1f4;padding:.1rem .3rem;border-radius:4px}
</style></head><body>""")
    parts.append("<h1>KernelWatch report</h1>")
    parts.append("<p class='muted'>Generated by tools/analyze.py from JSONL output.</p>")

    labelled = sum(stats["accuracy"].values())
    cards = [
        ("events", stats["events"]), ("alerts", stats["alerts"]),
        ("rule hits", sum(stats["rule_hits"].values())), ("bad lines", stats["bad_lines"]),
    ]
    if labelled:
        m = accuracy_metrics(stats["accuracy"])
        cards += [("precision", "%.2f" % m["precision"]), ("recall", "%.2f" % m["recall"]),
                  ("f1", "%.2f" % m["f1"])]
    parts.append("<div class='cards'>" + "".join(
        "<div class='card'><div class='k'>%s</div><div class='v'>%s</div></div>" % (esc(k), esc(str(v)))
        for k, v in cards) + "</div>")

    parts.append("<h2>Events by type</h2>" + barchart(stats["event_types"]))
    parts.append("<h2>Rule hits</h2>" + barchart(stats["rule_hits"]))
    parts.append("<h2>Alerts by process</h2>" + barchart(stats["alerts_by_comm"]))
    parts.append("<h2>Top network peers</h2>" + barchart(stats["top_dests"], 8))

    if stats["pids"]:
        ranked = sorted(stats["pids"].items(), key=lambda kv: (-kv[1]["score"], kv[0]))[:15]
        parts.append("<h2>Scored processes</h2>" + table(
            [(pid, info["comm"], info["score"], info["hits"], ",".join(sorted(info["types"])))
             for pid, info in ranked],
            ["pid", "comm", "score", "hits", "event types"]))

    if labelled:
        m = accuracy_metrics(stats["accuracy"])
        parts.append("<h2>Detection accuracy (%d labelled events)</h2>" % labelled)
        parts.append(table([(m["tp"], m["fp"], m["fn"], m["tn"], "%.4f" % m["precision"],
                             "%.4f" % m["recall"], "%.4f" % m["f1"])],
                           ["tp", "fp", "fn", "tn", "precision", "recall", "f1"]))
        rows = []
        for rid in sorted(stats["rule_accuracy"]):
            rm = accuracy_metrics(stats["rule_accuracy"][rid])
            rows.append((rid, stats["rule_severity"].get(rid, "?"), rm["tp"], rm["fp"], rm["fn"],
                         "%.2f" % rm["precision"], "%.2f" % rm["recall"]))
        parts.append("<h2>Per-rule accuracy</h2>" + table(
            rows, ["rule", "severity", "tp", "fp", "fn", "precision", "recall"]))

    if stats["overhead"]:
        rows = []
        for s in stats["overhead"]:
            rows.append((s.get("events_total", 0), "%.1f" % float(s.get("events_per_sec", 0)),
                         "%.2f%%" % float(s.get("cpu_percent", 0)), s.get("rss_kb", 0)))
        parts.append("<h2>Overhead samples</h2>" + table(
            rows, ["events total", "events/s", "cpu", "rss kB"]))

    parts.append("</body></html>\n")
    return "\n".join(parts)


def json_summary(stats):
    labelled = sum(stats["accuracy"].values())
    out = {
        "records": stats["records"],
        "events": stats["events"],
        "alerts": stats["alerts"],
        "bad_lines": stats["bad_lines"],
        "event_types": dict(stats["event_types"]),
        "rule_hits": dict(stats["rule_hits"]),
        "alerts_by_severity": dict(stats["alerts_by_severity"]),
        "alerts_by_comm": dict(stats["alerts_by_comm"]),
        "top_comm": dict(stats["top_comm"].most_common(10)),
        "top_dests": dict(stats["top_dests"].most_common(10)),
        "pids": {pid: {"comm": info["comm"], "score": info["score"], "hits": info["hits"]}
                 for pid, info in stats["pids"].items()},
        "overhead": stats["overhead"],
    }
    if labelled:
        out["accuracy"] = accuracy_metrics(stats["accuracy"])
        out["per_rule"] = {rid: accuracy_metrics(acc) for rid, acc in sorted(stats["rule_accuracy"].items())}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Summarise KernelWatch JSONL output")
    ap.add_argument("input", help="JSONL file produced by kernelwatch run/replay -format json")
    ap.add_argument("--html", metavar="FILE", help="write an HTML report to FILE")
    ap.add_argument("--json", metavar="FILE", help="write a JSON summary to FILE")
    ap.add_argument("--quiet", action="store_true", help="do not print the text report")
    args = ap.parse_args(argv)

    try:
        records = list(load(args.input))
    except OSError as exc:
        print("analyze.py: cannot read %s: %s" % (args.input, exc), file=sys.stderr)
        return 1

    stats = analyse(records)

    if not args.quiet:
        print_report(stats, sys.stdout)

    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(html_report(stats))
        except OSError as exc:
            print("analyze.py: cannot write %s: %s" % (args.html, exc), file=sys.stderr)
            return 1
        print("wrote HTML report to %s" % args.html, file=sys.stderr)

    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(json_summary(stats), fh, indent=2, sort_keys=True)
                fh.write("\n")
        except OSError as exc:
            print("analyze.py: cannot write %s: %s" % (args.json, exc), file=sys.stderr)
            return 1
        print("wrote JSON summary to %s" % args.json, file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
