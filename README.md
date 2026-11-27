# PyVulnScan: Python Automated Network & Web Vulnerability Scanner

A command-line tool that finds open ports and common web weaknesses, then writes HTML and JSON reports. It **detects only**: no exploitation, password guessing or denial of service.

> **Use it only on systems you own or have written permission to test.** Unauthorised scanning can be illegal.

## Features

| Area | Checks |
| --- | --- |
| Network | Multithreaded TCP connect scan, banner grabbing, risky services, version disclosure |
| Web (passive) | Security headers, cookie attributes, HTTP transport, CSRF token heuristic, exposed files, directory listing, HTTP methods |
| Web (active) | Reflected XSS, error-based SQL injection, open redirect |
| Safety | Public targets refused without `--authorized`, crawl stays on one origin, logout/delete links skipped, POST forms not probed by default |

## Quick start (Python 3.10+)

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-lab.txt
```

Terminal 1, start the practice target (localhost only):

```bash
python lab/vulnerable_app.py
```

Terminal 2, with the same environment activated, scan it:

```bash
python -m pyvulnscan http://127.0.0.1:5000 --ports 4990-5010
```

Open `reports/report.html` in a browser. Example output is in [`sample_reports/`](sample_reports/).

On macOS, port 5000 may be taken by AirPlay. Use `python lab/vulnerable_app.py --port 5055` and scan port 5055.

## Options

| Option | Meaning |
| --- | --- |
| `--mode all\|network\|web` | What to run (default `all`) |
| `--ports 22,80,8000-8100` | Ports to scan (default: a common list) |
| `--passive` | Skip injection probes |
| `--test-post` | Also probe POST forms (may create data) |
| `--max-pages N` | Crawl limit (default 50) |
| `--delay SECONDS` | Pause between web requests |
| `--timeout`, `--workers` | Port scan tuning |
| `--insecure` | Do not verify TLS certificates |
| `--authorized` | Confirm written permission for a public target |
| `--output DIR` | Report folder (default `reports`) |

## Tests

```bash
python -m unittest -v
```

## Layout

```
pyvulnscan/   cli, scope, network, http, crawler, checks, injection, web, report, models
lab/          deliberately vulnerable Flask app (never deploy it)
tests/        unit and integration tests
sample_reports/  output from scanning the lab
```

## Limitations

- TCP only; no UDP or SYN scan, no OS detection, no CVE database lookup.
- Does not run JavaScript or log in, so single-page apps and private pages are missed.
- Only error-based SQL injection and reflected XSS are tested. Blind and stored variants are not.
- Findings are indicators. Confirm them manually. A clean report does not prove a site is secure.
