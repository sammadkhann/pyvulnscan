"""Writes scan results as JSON and as a self-contained HTML page."""
from __future__ import annotations

import json
from html import escape
from pathlib import Path

from .models import ScanResult

STYLE = """body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1000px;padding:0 1rem;color:#1c2330}
table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #d5d9e0;padding:.5rem;
text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#f1f3f6;overflow-wrap:normal}
.High{color:#b3261e;font-weight:700}.Medium{color:#a15c00;font-weight:700}.Low{color:#1d5fa7}.Info{color:#555}
td.High,td.Medium,td.Low,td.Info{white-space:nowrap}"""


def table(headers: list[str], rows: list[list[str]]) -> str:
    """Build an HTML table. Every cell is escaped: scanned data is untrusted."""
    if not rows:
        return "<p>None.</p>"
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = ""
    for row in rows:
        cells = ""
        for header, cell in zip(headers, row):
            css = f' class="{escape(cell)}"' if header == "Severity" else ""
            cells += f"<td{css}>{escape(cell)}</td>"
        body += f"<tr>{cells}</tr>"
    return f"<table><tr>{head}</tr>{body}</table>"


def to_html(result: ScanResult) -> str:
    counts = result.summary()
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>PyVulnScan report</title><style>{STYLE}</style></head><body>",
        "<h1>PyVulnScan report</h1>",
        f"<p>Target: <b>{escape(result.target)}</b><br>Started: {escape(result.started)}<br>"
        f"Duration: {result.duration_seconds:.2f} s</p>",
        "<h2>Summary</h2>",
        table(list(counts), [[str(v) for v in counts.values()]]),
        "<h2>Findings</h2>",
        table(["Severity", "Finding", "Location", "Evidence", "Recommendation"],
              [[f.severity, f.title, f.location, f.evidence, f.recommendation]
               for f in result.sorted_findings()]),
        "<h2>Open ports</h2>",
        table(["Port", "Service", "Banner"],
              [[str(p.port), p.service, p.banner] for p in result.open_ports]),
        "<h2>Pages crawled</h2>",
        table(["URL"], [[u] for u in result.pages_crawled]),
    ]
    if result.errors:
        parts += ["<h2>Errors</h2>", table(["Message"], [[e] for e in result.errors])]
    parts.append("</body></html>")
    return "".join(parts)


def write_reports(result: ScanResult, directory: str) -> tuple[Path, Path]:
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    json_path, html_path = folder / "report.json", folder / "report.html"
    json_path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    html_path.write_text(to_html(result), encoding="utf-8")
    return json_path, html_path
