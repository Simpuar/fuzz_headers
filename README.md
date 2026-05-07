# forwarded_fuzz

Small Python helper around [ProjectDiscovery httpx](https://github.com/projectdiscovery/httpx): baseline-probe a host list, then re-probe each live URL with bypass headers (each value taken from an IP list) and diff `status_code`, `title`, `words`, and `lines` against the baseline. Differences stream to `changes.csv`; the terminal highlights likely access bypasses (4xx→2xx/3xx) and separates IP-allowlist-style hits from generic header-presence noise.

## Requirements

- Python 3.10+
- `httpx` from ProjectDiscovery installed and on your `PATH` (not the Python `httpx` library).

## Quick start

Copy [`examples/subdomains.sample.txt`](examples/subdomains.sample.txt) and [`examples/ips.sample.txt`](examples/ips.sample.txt) to `subdomains.txt` and `ips.txt` in the repo root (those filenames are ignored by git so you do not commit targets).

```bash
python3 fuzz_headers.py subdomains.txt ips.txt
python3 fuzz_headers.py --skip-baseline subdomains.txt ips.txt   # reuse baseline.csv
python3 fuzz_headers.py subdomains.txt ips.txt X-Forwarded-For     # fuzz one header only
python3 verify.py                                                  # re-check changes.csv
```

Outputs: `baseline.csv` (first run), `changes.csv` (always overwritten on a new fuzz run).