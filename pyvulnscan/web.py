"""Runs the whole web assessment in order."""
from __future__ import annotations

from . import checks
from .crawler import crawl
from .http import Client
from .injection import run_injection_checks
from .models import ScanResult


def scan_web(client: Client, result: ScanResult, max_pages: int = 50,
             passive_only: bool = False, test_post: bool = False) -> None:
    crawled = crawl(client, max_pages, result.errors)
    result.pages_crawled = list(crawled.pages)
    if not crawled.pages:
        result.errors.append("No pages could be fetched; web checks were skipped.")
        return
    checks.check_transport(client, crawled, result)
    checks.check_headers(client, crawled, result)
    checks.check_cookies(client, crawled, result)
    checks.check_csrf(crawled, result)
    checks.check_sensitive_paths(client, result)
    checks.check_methods(client, result)
    if not passive_only:
        run_injection_checks(client, crawled, result, test_post)
