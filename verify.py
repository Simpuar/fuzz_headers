#!/usr/bin/env python3
"""
verify.py — re-check bypass findings from changes.csv.

Filters rows where baseline is 4xx/5xx and fuzz is 2xx/3xx, de-duplicates by
url+header+ip, then runs httpx once per row with the same -H header:value.

Requires ProjectDiscovery httpx on PATH (same as fuzz_headers.py).

Usage:
    python3 verify.py                 # reads ./changes.csv
    python3 verify.py my_changes.csv
"""

from __future__ import annotations

import csv
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# ---- colour helpers -------------------------------------------------------

_TTY = sys.stdout.isatty()
def _c(code: str, t: str) -> str: return f"\033[{code}m{t}\033[0m" if _TTY else t
def green(t):  return _c("32", t)
def red(t):    return _c("31", t)
def yellow(t): return _c("33", t)
def cyan(t):   return _c("36", t)
def bold(t):   return _c("1",  t)
def dim(t):    return _c("2",  t)

# ---- bypass transition filter ---------------------------------------------

BYPASS_FROM = {str(c) for c in range(400, 600)}   # 4xx, 5xx
BYPASS_TO   = {str(c) for c in range(200, 400)}   # 2xx, 3xx

def is_bypass(row: dict) -> bool:
    b = row["baseline_status_code"].strip()
    f = row["fuzz_status_code"].strip()
    return b in BYPASS_FROM and f in BYPASS_TO

# ---- re-verify a single finding ------------------------------------------

def verify_one(row: dict) -> dict:
    url    = row["url"]
    header = row["header"]
    ip     = row["ip"]
    b_code = row["baseline_status_code"]
    f_code = row["fuzz_status_code"]

    with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        cmd = [
            "httpx", "-silent", "-csv", f"-o={tmp_path}",
            "-H", f"{header}: {ip}",
        ]
        subprocess.run(
            cmd,
            input=url,
            text=True,
            capture_output=True,
            check=False,
        )

        result_row: dict = {}
        p = Path(tmp_path)
        if p.exists() and p.stat().st_size:
            with open(p, newline="", encoding="utf-8", errors="replace") as f:
                rows = list(csv.DictReader(f))
                if rows:
                    result_row = rows[0]
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    verified_code = result_row.get("status_code", "?").strip()
    title         = result_row.get("title", "").strip()
    size          = result_row.get("content_length", result_row.get("words", "?")).strip()
    confirmed     = verified_code == f_code

    return {
        "url":       url,
        "header":    header,
        "ip":        ip,
        "b_code":    b_code,
        "f_code":    f_code,
        "now_code":  verified_code,
        "title":     title,
        "size":      size,
        "confirmed": confirmed,
    }

# ---- main -----------------------------------------------------------------

def main() -> None:
    csv_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("changes.csv")
    if not csv_path.exists():
        print(red(f"[!] {csv_path} not found"), file=sys.stderr)
        sys.exit(1)

    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        all_rows = list(csv.DictReader(f))

    bypass_rows = [r for r in all_rows if is_bypass(r)]

    # de-duplicate: for same URL keep the best transition (prefer →200 > →301 > other)
    # but keep all distinct url+header combinations
    seen: set[tuple] = set()
    unique: list[dict] = []
    for r in bypass_rows:
        key = (r["url"], r["header"], r["ip"])
        if key not in seen:
            seen.add(key)
            unique.append(r)

    if not unique:
        print(yellow("[=] No bypass transitions found in changes.csv"))
        sys.exit(0)

    print(bold(f"[*] Verifying {len(unique)} bypass findings from {csv_path} …\n"))

    _lock   = threading.Lock()
    results = []
    done    = [0]

    def _progress():
        with _lock:
            done[0] += 1
            print(f"\r    {done[0]}/{len(unique)}", end="", flush=True)

    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {pool.submit(verify_one, r): r for r in unique}
        for fut in as_completed(futures):
            try:
                res = fut.result()
            except Exception as e:
                r = futures[fut]
                res = {**r, "now_code": "ERR", "title": str(e),
                       "size": "?", "confirmed": False,
                       "b_code": r["baseline_status_code"],
                       "f_code": r["fuzz_status_code"]}
            with _lock:
                done[0] += 1
                results.append(res)
                print(f"\r    {done[0]}/{len(unique)}", end="", flush=True)

    print(f"\r{' ':40}\r", end="")

    # sort: confirmed first, then by URL
    results.sort(key=lambda r: (not r["confirmed"], r["url"]))

    confirmed   = [r for r in results if r["confirmed"]]
    unconfirmed = [r for r in results if not r["confirmed"]]

    # ---- confirmed bypasses -----------------------------------------------
    if confirmed:
        print(bold(green(f"[!] {len(confirmed)} CONFIRMED bypass(es):\n")))
        prev_url = None
        for r in confirmed:
            if r["url"] != prev_url:
                print(f"  {bold(r['url'])}")
                prev_url = r["url"]
            trans = green(f"{r['b_code']} → {r['now_code']}")
            hdr   = yellow(f"{r['header']}: {r['ip']}")
            title = cyan(r["title"]) if r["title"] else dim("(no title)")
            print(f"    [{hdr}]  {trans}  {title}  size={r['size']}")
        print()

    # ---- not reproduced ---------------------------------------------------
    if unconfirmed:
        print(dim(f"[~] {len(unconfirmed)} finding(s) not reproduced (flaky / rate-limited):"))
        for r in unconfirmed:
            print(dim(f"    {r['url']}  [{r['header']}: {r['ip']}]"
                      f"  expected {r['f_code']}  got {r['now_code']}"))
        print()

    if not confirmed:
        print(yellow("[=] No bypasses confirmed on re-check (may be rate-limited or flaky)."))

if __name__ == "__main__":
    main()
