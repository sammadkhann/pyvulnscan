"""Command-line interface."""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime
from urllib.parse import urlsplit

from . import __version__
from .http import Client
from .models import ScanResult
from .network import parse_ports, scan_network
from .report import write_reports
from .scope import ScopeError, check_scope
from .web import scan_web


def positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyvulnscan",
        description="Detection-only network and web vulnerability scanner. "
                    "Use it only on systems you own or are permitted to test.")
    parser.add_argument("target", help="host, IP address or http(s) URL")
    parser.add_argument("--mode", choices=("all", "network", "web"), default="all")
    parser.add_argument("--ports", default="common", help="e.g. 22,80,8000-8100 (default: common)")
    parser.add_argument("--timeout", type=float, default=1.0, help="port timeout in seconds")
    parser.add_argument("--workers", type=positive_int, default=100, help="scanner threads")
    parser.add_argument("--max-pages", type=positive_int, default=50, help="crawl limit")
    parser.add_argument("--delay", type=float, default=0.0, help="pause between web requests")
    parser.add_argument("--passive", action="store_true", help="skip injection probes")
    parser.add_argument("--test-post", action="store_true",
                        help="also probe POST forms (may create data; use on test systems)")
    parser.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    parser.add_argument("--authorized", action="store_true",
                        help="I have written permission to scan this public target")
    parser.add_argument("--output", default="reports", help="report folder")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def run(args: argparse.Namespace) -> ScanResult:
    is_url = "://" in args.target
    url = args.target if is_url else f"http://{args.target}"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScopeError("Target must be a host name, IP address or http(s) URL.")
    parts.port  # raises ValueError for an invalid port
    ip = check_scope(parts.hostname, args.authorized)

    result = ScanResult(target=args.target,
                        started=datetime.now().astimezone().isoformat(timespec="seconds"))
    start = time.perf_counter()
    if args.mode in ("all", "network"):
        ports = parse_ports(args.ports)
        if parts.port and args.ports == "common":
            ports = sorted({*ports, parts.port})
        print(f"[*] Scanning {len(ports)} ports on {ip} ...")
        scan_network(ip, ports, result, args.timeout, args.workers)
        for port in result.open_ports:
            print(f"    {port.port:>5}/tcp open  {port.service:<12} {port.banner}")
    if args.mode in ("all", "web"):
        base = url if urlsplit(url).path else url + "/"
        print(f"[*] Testing web application at {base} ...")
        client = Client(base, delay=args.delay, verify_tls=not args.insecure)
        scan_web(client, result, args.max_pages, args.passive, args.test_post)
        print(f"    {len(result.pages_crawled)} pages crawled")
    result.duration_seconds = round(time.perf_counter() - start, 2)
    return result


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run(args)
        json_path, html_path = write_reports(result, args.output)
    except (ScopeError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Scan cancelled.", file=sys.stderr)
        return 130

    print(f"\n[*] {len(result.findings)} findings in {result.duration_seconds} s")
    for finding in result.sorted_findings():
        print(f"    [{finding.severity:<6}] {finding.title} - {finding.location}")
    for error in result.errors:
        print(f"    [error ] {error}")
    print(f"\n[*] Reports: {html_path}  {json_path}")
    return 0
