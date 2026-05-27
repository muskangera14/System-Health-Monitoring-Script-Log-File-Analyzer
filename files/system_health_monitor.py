#!/usr/bin/env python3
"""
System Health Monitoring Script
Monitors CPU, memory, disk, and processes — alerts if thresholds are exceeded.
"""

import os
import sys
import logging
from datetime import datetime

# ── Try to import psutil ──────────────────────────────────────────────────────
try:
    import psutil
except ImportError:
    print("Installing psutil...")
    os.system(f"{sys.executable} -m pip install psutil --break-system-packages -q")
    import psutil

# ── Thresholds (%) ────────────────────────────────────────────────────────────
THRESHOLDS = {
    "cpu":    80.0,
    "memory": 85.0,
    "disk":   90.0,
}

LOG_FILE = "/home/claude/system_health.log"

# ── Logging setup ─────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger(__name__)

SEPARATOR = "─" * 60

def section(title: str):
    log.info(SEPARATOR)
    log.info(f"  {title}")
    log.info(SEPARATOR)

def alert(metric: str, value: float, threshold: float):
    log.warning(f"⚠  ALERT: {metric} is {value:.1f}% — exceeds threshold of {threshold:.1f}%")

# ── Checks ────────────────────────────────────────────────────────────────────

def check_cpu():
    section("CPU Usage")
    usage = psutil.cpu_percent(interval=1)
    count = psutil.cpu_count(logical=True)
    freq  = psutil.cpu_freq()

    log.info(f"  Logical cores : {count}")
    if freq:
        log.info(f"  Frequency     : {freq.current:.0f} MHz  (max {freq.max:.0f} MHz)")
    log.info(f"  Usage         : {usage:.1f}%")

    if usage > THRESHOLDS["cpu"]:
        alert("CPU usage", usage, THRESHOLDS["cpu"])
    else:
        log.info(f"  Status        : ✓ OK  (threshold {THRESHOLDS['cpu']:.0f}%)")
    return usage

def check_memory():
    section("Memory Usage")
    vm   = psutil.virtual_memory()
    swap = psutil.swap_memory()

    def fmt(b): return f"{b / (1024**3):.2f} GB"

    log.info(f"  Total RAM     : {fmt(vm.total)}")
    log.info(f"  Used          : {fmt(vm.used)}  ({vm.percent:.1f}%)")
    log.info(f"  Available     : {fmt(vm.available)}")
    log.info(f"  Swap used     : {fmt(swap.used)} / {fmt(swap.total)}  ({swap.percent:.1f}%)")

    if vm.percent > THRESHOLDS["memory"]:
        alert("Memory usage", vm.percent, THRESHOLDS["memory"])
    else:
        log.info(f"  Status        : ✓ OK  (threshold {THRESHOLDS['memory']:.0f}%)")
    return vm.percent

def check_disk():
    section("Disk Space")
    alerts_fired = 0
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except PermissionError:
            continue
        pct = usage.percent
        def fmt(b): return f"{b / (1024**3):.1f} GB"
        log.info(f"  {part.mountpoint:<20}  {fmt(usage.used):>8} / {fmt(usage.total):>8}  ({pct:.1f}%)")
        if pct > THRESHOLDS["disk"]:
            alert(f"Disk usage on {part.mountpoint}", pct, THRESHOLDS["disk"])
            alerts_fired += 1
    if alerts_fired == 0:
        log.info(f"  Status        : ✓ OK  (threshold {THRESHOLDS['disk']:.0f}%)")
    return alerts_fired

def check_processes():
    section("Top 10 Processes by CPU")
    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status"]):
        try:
            procs.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # Second pass to get real CPU readings
    import time; time.sleep(0.5)
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status"]):
        try:
            procs.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    top = sorted(procs, key=lambda x: x["cpu_percent"] or 0, reverse=True)[:10]
    log.info(f"  {'PID':>7}  {'NAME':<25}  {'CPU%':>6}  {'MEM%':>6}  STATUS")
    log.info(f"  {'─'*7}  {'─'*25}  {'─'*6}  {'─'*6}  {'─'*10}")
    for p in top:
        log.info(
            f"  {p['pid']:>7}  {(p['name'] or 'N/A'):<25}  "
            f"{(p['cpu_percent'] or 0):>6.1f}  {(p['memory_percent'] or 0):>6.1f}  {p['status']}"
        )
    total = psutil.pids().__len__()
    log.info(f"\n  Total running processes: {total}")

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    log.info("=" * 60)
    log.info(f"  SYSTEM HEALTH REPORT  —  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log.info("=" * 60)

    cpu_pct = check_cpu()
    mem_pct = check_memory()
    check_disk()
    check_processes()

    section("Summary")
    issues = []
    if cpu_pct    > THRESHOLDS["cpu"]:    issues.append(f"CPU {cpu_pct:.1f}%")
    if mem_pct    > THRESHOLDS["memory"]: issues.append(f"Memory {mem_pct:.1f}%")

    if issues:
        log.warning(f"  ⚠  {len(issues)} alert(s): {', '.join(issues)}")
    else:
        log.info("  ✓  All metrics within normal thresholds.")
    log.info(f"  Log saved to: {LOG_FILE}")
    log.info("=" * 60)

if __name__ == "__main__":
    main()
