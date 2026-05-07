#!/usr/bin/env python3
"""
fuzz_headers.py — httpx wrapper for IP-bypass header fuzzing.

Workflow:
  1. Baseline: pipe hosts into httpx -csv -o baseline.csv (or load with --skip-baseline).
  2. For each alive URL × each bypass header × each IP from ips.txt, re-run httpx with -H.
  3. Diff status_code / title / words / lines vs baseline; append rows to changes.csv.

Requires ProjectDiscovery httpx on PATH: https://github.com/projectdiscovery/httpx

Usage:
  python3 fuzz_headers.py [--skip-baseline] <hosts.txt> <ips.txt> [HeaderName]

Outputs (fixed names): baseline.csv, changes.csv
Optional third argument limits fuzzing to a single header (e.g. X-Forwarded-For).
"""

from __future__ import annotations

import csv
import os
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Headers to test
# ---------------------------------------------------------------------------

BYPASS_HEADERS: list[str] = [
    # Classic forwarded-for / real IP
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Original-IP",
    "X-Originating-IP",
    "X-Remote-IP",
    "X-Remote-Addr",
    "X-Client-IP",
    "X-Cluster-Client-IP",
    # Trust / proxy declarations
    "True-Client-IP",
    "CF-Connecting-IP",          # Cloudflare
    "Fastly-Client-IP",          # Fastly CDN
    "X-ProxyUser-Ip",            # Google services
    "X-Custom-IP-Authorization", # some WAFs honour this
    # Host / routing overrides
    "X-Forwarded-Host",
    "X-Host",
    "X-Backend-Host",
    "X-Forwarded-By",
    # Generic forwarding / proxy chain
    "Forwarded",                 # RFC 7239  e.g. "for=IP"
    "Via",
    "X-Forwarded",
    # Less common but seen in the wild
    "X-Azure-ClientIP",          # Azure Front Door
    "X-Akamai-Remote-IP",        # Akamai
    "X-Oracle-Client-IP",
    "X-Forwarded-Server",
    "X-Rewrite-URL",             # IIS path bypass
    "X-Original-URL",            # Nginx / Django bypass
]

# Fields used for change detection (must match httpx CSV column names)
COMPARE_FIELDS: tuple[str, ...] = ("status_code", "title", "words", "lines")

# Cloudflare generates these status codes itself — not real app responses
_CF_STATUS_CODES = {"520", "521", "522", "523", "524", "525", "526", "527", "530"}

# Cloudflare challenge / block page title fragments
_CF_TITLE_FRAGMENTS = (
    "attention required",
    "just a moment",
    "access denied",
    "please wait",
    "cloudflare",
    "ray id",
    "enable javascript",
    "checking your browser",
)

# IPs that are obviously fake / private — if a bypass only fires on real IPs
# and NOT on these, it's an IP-allowlist bypass.  If it fires on these too,
# the server doesn't check the value at all (header-presence bypass).
_FAKE_IPS = {"127.0.0.1", "0.0.0.0", "::1", "localhost",
             "10.0.0.1", "192.168.1.1"}


def _is_cloudflare_noise(row: Row) -> bool:
    """Return True if the row looks like a Cloudflare challenge/error page."""
    code  = row.get("status_code", "").strip()
    title = row.get("title", "").lower().strip()
    if code in _CF_STATUS_CODES:
        return True
    return any(f in title for f in _CF_TITLE_FRAGMENTS)


def _is_access_bypass(old: str, new: str) -> bool:
    """True when the status-code transition looks like a real access bypass."""
    return old.startswith("4") and (new.startswith("2") or new.startswith("3"))


def _is_noise_transition(old: str, new: str) -> bool:
    """True for transitions that aren't access-related (rate-limit shuffling, server errors)."""
    # 4xx→4xx: rate-limit or error variation, not an access bypass
    if old.startswith("4") and new.startswith("4"):
        return True
    # anything→5xx: server errors
    if new.startswith("5"):
        return True
    # 403→400: server rejected the injected header, not an access grant
    if old == "403" and new == "400":
        return True
    # x→403: header caused MORE restriction (CF WAF blocklist, not a bypass)
    if new == "403" and not old.startswith("4"):
        return True
    # x→401: similar — becoming more restricted
    if new == "401" and not old.startswith("4"):
        return True
    return False

# ---------------------------------------------------------------------------
# ANSI colours (disabled automatically when not a TTY)
# ---------------------------------------------------------------------------

_USE_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def green(t: str) -> str:  return _c("32", t)
def yellow(t: str) -> str: return _c("33", t)
def cyan(t: str) -> str:   return _c("36", t)
def bold(t: str) -> str:   return _c("1",  t)
def red(t: str) -> str:    return _c("31", t)


# ---------------------------------------------------------------------------
# httpx helpers
# ---------------------------------------------------------------------------

Row = dict[str, str]


def _url_key(row: Row) -> str:
    """Return a stable key for a result row."""
    return row.get("url") or row.get("input") or row.get("host") or ""


def run_httpx(
    hosts: list[str],
    out_csv: str | Path | None = None,
    extra_args: list[str] | None = None,
    silent: bool = True,
) -> dict[str, Row]:
    """
    Pipe *hosts* into httpx, collect results as {url → row}.

    Returns an empty dict on failure instead of raising, so a single
    unresponsive batch never aborts the whole run.
    """
    if not hosts:
        return {}

    extra_args = extra_args or []
    delete_tmp = out_csv is None

    if out_csv is None:
        tmp = tempfile.NamedTemporaryFile(suffix=".csv", delete=False)
        tmp.close()
        out_csv = tmp.name

    out_csv = str(out_csv)
    cmd: list[str] = ["httpx", "-csv", f"-o={out_csv}"]
    if silent:
        cmd.append("-silent")
    cmd += extra_args

    try:
        subprocess.run(
            cmd,
            input="\n".join(hosts),
            text=True,
            capture_output=True,
            check=False,        # httpx exits non-zero when nothing is alive
        )
    except FileNotFoundError:
        print(red("[!] httpx not found — make sure it is on your PATH."), file=sys.stderr)
        sys.exit(1)

    rows: dict[str, Row] = {}
    csv_path = Path(out_csv)
    if csv_path.exists() and csv_path.stat().st_size:
        try:
            with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    key = _url_key(row)
                    if key:
                        rows[key] = row
        except Exception as exc:
            print(yellow(f"[!] Could not parse CSV {out_csv}: {exc}"), file=sys.stderr)

    if delete_tmp:
        csv_path.unlink(missing_ok=True)

    return rows


def alive_rows(rows: dict[str, Row]) -> dict[str, Row]:
    """Keep only rows that have a non-empty status code."""
    return {
        url: row for url, row in rows.items()
        if row.get("status_code", "").strip()
    }


# ---------------------------------------------------------------------------
# Diff logic
# ---------------------------------------------------------------------------

Change = dict[str, tuple[str, str]]   # field → (baseline_val, fuzz_val)


def diff_rows(baseline: Row, fuzz: Row) -> Change:
    """Return fields that changed between baseline and fuzz results."""
    changes: Change = {}
    for field in COMPARE_FIELDS:
        b = baseline.get(field, "").strip()
        v = fuzz.get(field, "").strip()
        if b != v:
            changes[field] = (b, v)
    return changes


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

Finding = dict[str, Any]


_CSV_FIELDS = (
    ["url", "header", "ip"]
    + [f"baseline_{f}" for f in COMPARE_FIELDS]
    + [f"fuzz_{f}"     for f in COMPARE_FIELDS]
)


def open_csv_writer(path: str):
    """Open changes CSV, write header, return (file_handle, DictWriter)."""
    fh = open(path, "w", newline="", encoding="utf-8")
    w  = csv.DictWriter(fh, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    fh.flush()
    return fh, w


def append_finding_csv(writer: csv.DictWriter, fh, finding: Finding) -> None:
    row: dict[str, str] = {
        "url":    finding["url"],
        "header": finding["header"],
        "ip":     finding["ip"],
    }
    for field in COMPARE_FIELDS:
        row[f"baseline_{field}"] = finding["baseline"].get(field, "")
        row[f"fuzz_{field}"]     = finding["fuzz"].get(field, "")
    writer.writerow(row)
    fh.flush()


def _is_status_change(finding: Finding) -> bool:
    return "status_code" in finding["changes"]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    skip_baseline = "--skip-baseline" in sys.argv
    argv = [a for a in sys.argv[1:] if a != "--skip-baseline"]

    if len(argv) not in (2, 3):
        print(f"usage: python3 {Path(sys.argv[0]).name} [--skip-baseline] <subdomains.txt> <ips.txt> [header]")
        print(f"       header: single header name, e.g. X-Forwarded-For")
        sys.exit(1)

    subs_path   = Path(argv[0])
    ips_path    = Path(argv[1])
    only_header = argv[2] if len(argv) == 3 else None

    for p in (subs_path, ips_path):
        if not p.exists():
            print(red(f"[!] File not found: {p}"), file=sys.stderr)
            sys.exit(1)

    hosts = [l.strip() for l in subs_path.read_text().splitlines() if l.strip()]
    ips   = [l.strip() for l in ips_path.read_text().splitlines()  if l.strip()]

    if not hosts:
        print(red("[!] Subdomains file is empty."), file=sys.stderr)
        sys.exit(1)
    if not ips:
        print(red("[!] IPs file is empty."), file=sys.stderr)
        sys.exit(1)

    if only_header:
        if only_header not in BYPASS_HEADERS:
            print(yellow(f"[!] '{only_header}' not in default list — using anyway"))
        headers = [only_header]
    else:
        headers = BYPASS_HEADERS
    total       = len(headers) * len(ips)
    baseline_csv = "baseline.csv"
    output_csv   = "changes.csv"

    print(bold("[*] fuzz_headers.py"))
    print(f"    hosts   : {len(hosts)}")
    print(f"    IPs     : {len(ips)}")
    print(f"    headers : {len(headers)}")
    print(f"    combos  : {total}")

    # ---- Step 1: baseline scan -------------------------------------------
    if skip_baseline and Path(baseline_csv).exists():
        print(bold(f"\n[1/3] Baseline scan skipped → reusing {baseline_csv}"))
        baseline_all: dict[str, Row] = {}
        with open(baseline_csv, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                key = _url_key(row)
                if key:
                    baseline_all[key] = row
    else:
        if skip_baseline:
            print(yellow(f"[!] --skip-baseline given but {baseline_csv} not found — running scan"))
        print(bold(f"\n[1/3] Baseline scan → {baseline_csv}"))
        baseline_all = run_httpx(hosts, out_csv=baseline_csv, silent=False)

    alive = alive_rows(baseline_all)

    if not alive:
        print(yellow("[!] No alive hosts found in baseline. Nothing to fuzz."))
        sys.exit(0)

    print(f"    alive : {len(alive)} / {len(hosts)}")

    # ---- Step 2: fuzz ----------------------------------------------------
    # auto-scale: more alive hosts → slower per combo → fewer workers needed;
    # fewer hosts → fast combos → ramp up. Cap at 50 to avoid mass bans.
    _cpu      = os.cpu_count() or 4
    _base     = max(5, _cpu * 3)               # IO-bound: 3× CPU is conservative
    _by_hosts = max(5, 300 // max(len(alive), 1) * 10)  # ~10 workers per 300 hosts
    workers   = min(_base, _by_hosts, total, 50)
    alive_list = list(alive.keys())
    print(bold(f"\n[2/3] Fuzzing {total} combinations  workers={workers} (auto, {len(alive_list)} alive hosts) …\n"))
    findings:  list[Finding]     = []
    seen_urls: dict[str, int]    = {}
    t_start  = time.monotonic()
    _recent:   list[float]       = []
    _lock      = threading.Lock()
    _done_ctr  = [0]   # mutable int for threads

    csv_fh, csv_writer = open_csv_writer(output_csv)
    print(f"    {bold(green('★'))} printed live  |  words/lines-only changes go silently to {output_csv}\n")

    # ---- helpers (all output protected by _lock) -------------------------

    def _fmt_seconds(s: float) -> str:
        s = int(s)
        h, rem = divmod(s, 3600)
        m, sec = divmod(rem, 60)
        if h:   return f"{h}h{m:02d}m{sec:02d}s"
        if m:   return f"{m}m{sec:02d}s"
        return f"{sec}s"

    def _redraw(header: str, ip: str) -> None:
        """Redraw progress line — call inside _lock."""
        d       = _done_ctr[0]
        pct     = d * 100 // total
        elapsed = time.monotonic() - t_start
        avg     = (sum(_recent) / len(_recent)) if _recent else (elapsed / max(d, 1))
        eta     = _fmt_seconds(avg * (total - d) / workers) if d < total else "done"
        filled  = pct * 20 // 100
        bar     = "█" * filled + "░" * (20 - filled)
        found   = len(findings)
        line    = (f"\r[{bar}] {pct:3d}%  {d}/{total}"
                   f"  elapsed {_fmt_seconds(elapsed)}  ETA {cyan(eta)}"
                   f"  found {bold(str(found))}  {yellow(header)}:{ip}")
        print(f"{line:<120}", end="", flush=True)

    _printed_urls: set[str] = set()   # urls already shown as ★

    def _print_status_hit(finding: Finding) -> None:
        """Print a status_code hit — only access bypasses, once per url+transition."""
        url      = finding["url"]
        old, new = finding["changes"]["status_code"]
        # Skip noise transitions entirely from live output
        if _is_noise_transition(old, new):
            return
        trans    = f"{old}→{new}"
        dedup_key = f"{url}|{trans}"
        if dedup_key in _printed_urls:
            return
        _printed_urls.add(dedup_key)
        label = yellow(f"{finding['header']}: {finding['ip']}")
        print(f"\r{' ':120}\r", end="")
        print(f"  {bold(green('★'))} {bold(url)}  [{label}]  "
              f"{bold(red(old))} → {bold(green(new))}")

    # ---- worker ----------------------------------------------------------

    _CHUNK = 300   # scan in chunks to avoid httpx dropping slow hosts

    def fuzz_combo(header: str, ip: str) -> list[Finding]:
        t0   = time.monotonic()
        rows: dict[str, Row] = {}
        hdr_args = ["-H", f"{header}: {ip}", "-timeout", "10", "-retries", "1"]
        for i in range(0, len(alive_list), _CHUNK):
            chunk = alive_list[i : i + _CHUNK]
            rows.update(run_httpx(chunk, extra_args=hdr_args, silent=True))
        dt = time.monotonic() - t0

        combo_findings: list[Finding] = []
        for url, fuzz_row in rows.items():
            if _is_cloudflare_noise(fuzz_row):
                continue
            baseline_row = alive.get(url, {})
            changes = diff_rows(baseline_row, fuzz_row)
            if changes:
                combo_findings.append({
                    "url": url, "header": header, "ip": ip,
                    "changes": changes, "baseline": baseline_row, "fuzz": fuzz_row,
                })
        return combo_findings, dt

    # ---- run -------------------------------------------------------------

    combos = [(h, ip) for h in headers for ip in ips]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(fuzz_combo, h, ip): (h, ip) for h, ip in combos}
        for fut in as_completed(futures):
            h, ip = futures[fut]
            try:
                combo_findings, dt = fut.result()
            except Exception:
                combo_findings, dt = [], 0.0

            with _lock:
                _done_ctr[0] += 1
                if len(_recent) >= 30:
                    _recent.pop(0)
                _recent.append(dt)

                for f in combo_findings:
                    findings.append(f)
                    seen_urls[f["url"]] = seen_urls.get(f["url"], 0) + 1
                    append_finding_csv(csv_writer, csv_fh, f)
                    if _is_status_change(f):
                        _print_status_hit(f)

                _redraw(h, ip)

    csv_fh.close()
    total_elapsed = time.monotonic() - t_start
    print(f"\r{' ':120}\r", end="")
    print(f"    done in {_fmt_seconds(total_elapsed)}  ({total} combos × {len(alive_list)} hosts)")

    # ---- Step 3: summary --------------------------------------------------
    print(bold("\n[3/3] Results"))
    if not findings:
        print(green("[=] No changes detected — baseline matches all fuzz results."))
        return

    print(bold(f"[!] {len(findings)} change(s) total → {output_csv}"))

    # Collect per-url: which IPs triggered a real access bypass
    # url → { transition → set(ips) }
    bypass_ips:  dict[str, dict[str, set[str]]] = {}   # access bypasses
    noise_hits:  dict[str, set[str]] = {}              # 4xx→4xx / 5xx / etc.
    # Track ALL fake-IP hits per url (across every header) to classify correctly
    fake_ip_urls: set[str] = set()

    status_hits = [f for f in findings if _is_status_change(f)]
    for f in status_hits:
        url      = f["url"]
        ip       = f["ip"]
        old, new = f["changes"]["status_code"]
        trans    = f"{old}→{new}"

        if _is_noise_transition(old, new):
            noise_hits.setdefault(url, set()).add(trans)
            continue

        if _is_access_bypass(old, new):
            bypass_ips.setdefault(url, {}).setdefault(trans, set()).add(ip)
            if ip in _FAKE_IPS:
                fake_ip_urls.add(url)

    # Classify each bypass URL at host level:
    # allowlist  = NEVER fires on fake IPs (across all headers/combos)
    # presence   = fires on fake IPs too → server ignores the header value
    allowlist_urls: list[tuple[str, dict[str, set[str]]]] = []
    presence_urls:  list[tuple[str, dict[str, set[str]]]] = []

    for url, trans_dict in bypass_ips.items():
        if url in fake_ip_urls:
            presence_urls.append((url, trans_dict))
        else:
            allowlist_urls.append((url, trans_dict))

    # ---- print confirmed bypasses (IP allowlist) -------------------------
    if allowlist_urls:
        print(bold(green(f"\n    [CONFIRMED] IP-allowlist bypass — {len(allowlist_urls)} host(s):")))
        print(_c("2", "    (never matched on obvious fake IPs — likely IP allowlist on trusted header value)") if _USE_COLOR
              else "    (never matched on obvious fake IPs — likely IP allowlist on trusted header value)")
        for url, trans_dict in sorted(allowlist_urls):
            print(f"      {bold(green('★'))} {bold(url)}")
            for trans, ips in sorted(trans_dict.items()):
                real_ips = sorted(ips - _FAKE_IPS)
                print(f"          {green(trans)}  IPs: {', '.join(real_ips)}")

    # ---- print header-presence bypasses ----------------------------------
    if presence_urls:
        print(bold(yellow(f"\n    [GENERIC] Header-presence bypass — {len(presence_urls)} host(s):")))
        print(_c("2", "    (fires on fake IPs too — server checks header existence, not value)") if _USE_COLOR
              else "    (fires on fake IPs too — server checks header existence, not value)")
        for url, trans_dict in sorted(presence_urls):
            all_ips = sorted(set().union(*trans_dict.values()))
            trans_str = ", ".join(sorted(trans_dict.keys()))
            print(f"      {yellow('~')} {url}  {yellow(trans_str)}  ({len(all_ips)} IPs)")

    # ---- noise summary (compact, no long list) ---------------------------
    n_noise_sc = len(noise_hits)
    n_words    = len([f for f in findings if not _is_status_change(f)])
    parts = []
    if n_noise_sc:
        parts.append(f"{n_noise_sc} status noise (4xx↔4xx / 5xx / bad-request)")
    if n_words:
        parts.append(f"{n_words} words/lines-only")
    if parts:
        print(_c("2", f"\n    ~ Filtered out: {', '.join(parts)}") if _USE_COLOR
              else f"\n    ~ Filtered out: {', '.join(parts)}")


if __name__ == "__main__":
    main()
