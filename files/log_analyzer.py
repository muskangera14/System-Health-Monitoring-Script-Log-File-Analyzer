#!/usr/bin/env python3
"""
Log File Analyzer
Parses Apache / Nginx combined-format access logs and produces a rich report.
"""

import re
import sys
import argparse
import logging
from pathlib import Path
from datetime import datetime
from collections import Counter, defaultdict

# ── Regex for Combined Log Format ────────────────────────────────────────────
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)

REPORT_FILE = "/home/claude/log_report.txt"
TOP_N       = 10

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    handlers=[
        logging.FileHandler(REPORT_FILE, mode="w"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger(__name__)

SEP  = "═" * 62
sep2 = "─" * 62

def header(title):
    log.info(f"\n{SEP}")
    log.info(f"  {title}")
    log.info(SEP)

def table(rows, col_headers, widths):
    fmt = "  " + "  ".join(f"{{:<{w}}}" for w in widths)
    log.info(fmt.format(*col_headers))
    log.info("  " + "  ".join("─" * w for w in widths))
    for row in rows:
        log.info(fmt.format(*[str(c) for c in row]))

# ── Parsing ───────────────────────────────────────────────────────────────────
def parse_log(filepath: str):
    records = []
    skipped = 0
    with open(filepath, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LOG_PATTERN.match(line.strip())
            if m:
                records.append(m.groupdict())
            else:
                skipped += 1
    return records, skipped

# ── Analysis ──────────────────────────────────────────────────────────────────
def analyse(records):
    total = len(records)
    status_count  = Counter()
    ip_count      = Counter()
    path_count    = Counter()
    method_count  = Counter()
    error_paths   = Counter()  # paths that returned 4xx/5xx
    ua_count      = Counter()
    hourly        = defaultdict(int)
    total_bytes   = 0

    for r in records:
        status  = r["status"]
        ip      = r["ip"]
        path    = r["path"].split("?")[0]   # strip query string
        method  = r["method"]
        ua      = r["ua"]
        size    = int(r["size"]) if r["size"] != "-" else 0

        status_count[status]  += 1
        ip_count[ip]          += 1
        path_count[path]      += 1
        method_count[method]  += 1
        ua_count[ua]          += 1
        total_bytes           += size

        if status.startswith(("4", "5")):
            error_paths[path] += 1

        try:
            dt = datetime.strptime(r["time"], "%d/%b/%Y:%H:%M:%S %z")
            hourly[dt.hour] += 1
        except ValueError:
            pass

    return {
        "total":        total,
        "total_bytes":  total_bytes,
        "status":       status_count,
        "ip":           ip_count,
        "path":         path_count,
        "method":       method_count,
        "ua":           ua_count,
        "error_paths":  error_paths,
        "hourly":       hourly,
    }

# ── Report sections ───────────────────────────────────────────────────────────
def report_overview(stats):
    header("OVERVIEW")
    log.info(f"  Total requests   : {stats['total']:,}")
    log.info(f"  Total data served: {stats['total_bytes'] / (1024**2):.2f} MB")

    s = stats["status"]
    ok   = sum(v for k, v in s.items() if k.startswith("2"))
    rdr  = sum(v for k, v in s.items() if k.startswith("3"))
    c4xx = sum(v for k, v in s.items() if k.startswith("4"))
    c5xx = sum(v for k, v in s.items() if k.startswith("5"))
    log.info(f"  2xx (success)    : {ok:,}  ({ok/stats['total']*100:.1f}%)")
    log.info(f"  3xx (redirects)  : {rdr:,}  ({rdr/stats['total']*100:.1f}%)")
    log.info(f"  4xx (client err) : {c4xx:,}  ({c4xx/stats['total']*100:.1f}%)")
    log.info(f"  5xx (server err) : {c5xx:,}  ({c5xx/stats['total']*100:.1f}%)")

def report_status_codes(stats):
    header("HTTP STATUS CODE BREAKDOWN")
    rows = [(code, cnt, f"{cnt/stats['total']*100:.1f}%")
            for code, cnt in sorted(stats["status"].items(), key=lambda x: -x[1])]
    table(rows, ["CODE", "COUNT", "SHARE"], [6, 10, 8])

def report_top_pages(stats):
    header(f"TOP {TOP_N} MOST REQUESTED PAGES")
    rows = [(path, cnt, f"{cnt/stats['total']*100:.1f}%")
            for path, cnt in stats["path"].most_common(TOP_N)]
    table(rows, ["PATH", "REQUESTS", "SHARE"], [35, 10, 8])

def report_404s(stats):
    count_404 = stats["status"].get("404", 0)
    header(f"404 NOT FOUND  ({count_404} total)")
    e404 = {p: c for p, c in stats["error_paths"].items()
            if any(r["status"] == "404" and r["path"].split("?")[0] == p
                   for r in [])}
    # Rebuild directly from error_paths filtered by status
    top_404 = stats["error_paths"].most_common(TOP_N)
    if top_404:
        rows = [(path, cnt) for path, cnt in top_404]
        table(rows, ["PATH", "COUNT"], [40, 8])
    else:
        log.info("  No 4xx/5xx errors found.")

def report_top_ips(stats):
    header(f"TOP {TOP_N} IP ADDRESSES BY REQUEST COUNT")
    rows = [(ip, cnt, f"{cnt/stats['total']*100:.1f}%")
            for ip, cnt in stats["ip"].most_common(TOP_N)]
    table(rows, ["IP ADDRESS", "REQUESTS", "SHARE"], [20, 10, 8])

def report_methods(stats):
    header("HTTP METHOD DISTRIBUTION")
    rows = [(m, c, f"{c/stats['total']*100:.1f}%")
            for m, c in stats["method"].most_common()]
    table(rows, ["METHOD", "COUNT", "SHARE"], [10, 10, 8])

def report_hourly(stats):
    header("TRAFFIC BY HOUR  (0–23)")
    hourly = stats["hourly"]
    if not hourly:
        log.info("  No timestamp data available.")
        return
    max_c = max(hourly.values()) if hourly else 1
    for h in range(24):
        c   = hourly.get(h, 0)
        bar = "█" * int(c / max_c * 30)
        log.info(f"  {h:02d}:00  {bar:<30}  {c:>5}")

def report_top_uas(stats):
    header(f"TOP {TOP_N} USER AGENTS")
    rows = [(ua[:55], cnt) for ua, cnt in stats["ua"].most_common(TOP_N)]
    table(rows, ["USER AGENT", "COUNT"], [57, 8])

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Web server log analyzer")
    parser.add_argument("logfile", nargs="?", default="/home/claude/sample_access.log")
    args = parser.parse_args()

    log.info(SEP)
    log.info(f"  WEB SERVER LOG ANALYZER  —  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log.info(f"  File: {args.logfile}")
    log.info(SEP)

    records, skipped = parse_log(args.logfile)
    log.info(f"\n  Parsed {len(records):,} records  |  Skipped (malformed): {skipped}")

    if not records:
        log.error("No valid log records found. Exiting.")
        sys.exit(1)

    stats = analyse(records)

    report_overview(stats)
    report_status_codes(stats)
    report_top_pages(stats)
    report_404s(stats)
    report_top_ips(stats)
    report_methods(stats)
    report_hourly(stats)
    report_top_uas(stats)

    log.info(f"\n{SEP}")
    log.info(f"  Report saved to: {REPORT_FILE}")
    log.info(SEP)

if __name__ == "__main__":
    main()
