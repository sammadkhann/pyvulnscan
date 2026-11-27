"""Active, non-destructive probes for reflected XSS, SQL errors and open redirects."""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from .crawler import CrawlResult, is_safe_link
from .http import Client
from .models import Finding, ScanResult

SQL_ERRORS = re.compile(
    r"you have an error in your sql syntax|warning: mysql|unclosed quotation mark|"
    r"quoted string not properly terminated|sqlite3?\.(operational|programming)error|"
    r"unrecognized token:|pg_query\(\)|psql(exception|error)|syntax error at or near|ora-\d{5}",
    re.I,
)

SKIP_TYPES = {"submit", "button", "reset", "file", "image", "password", "hidden", "checkbox", "radio"}
REDIRECT_NAMES = {"next", "url", "redirect", "return", "returnurl", "dest", "destination", "continue"}


def collect_targets(crawl: CrawlResult, test_post: bool) -> list[tuple[str, str, dict, str]]:
    """Return unique (method, url_without_query, params, parameter_to_test)."""
    targets, seen = [], set()

    def add(method: str, url: str, params: dict, names) -> None:
        for name in names:
            key = (method, url, name)
            if key not in seen:
                seen.add(key)
                targets.append((method, url, params, name))

    for url in crawl.pages:
        parts = urlsplit(url)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        add("get", urlunsplit(parts._replace(query="")), params, params)

    for form in crawl.forms:
        # POST can change data on the server, so it is tested only on request.
        if form.method == "post" and not test_post:
            continue
        if form.method not in ("get", "post") or not is_safe_link(form.action):
            continue
        parts = urlsplit(form.action)
        params = {name: value or "test" for name, _, value in form.inputs}
        names = [name for name, kind, _ in form.inputs if kind not in SKIP_TYPES]
        add(form.method, urlunsplit(parts._replace(query="")), params, names)
    return targets


def send(client: Client, method: str, url: str, params: dict):
    kwargs = {"params": params} if method == "get" else {"data": params}
    try:
        return client.request(method.upper(), url, max_redirects=0, **kwargs)
    except requests.RequestException:
        return None


def describe(method: str, url: str, name: str) -> str:
    return f"{url} [{method.upper()} parameter '{name}']"


def test_xss(client: Client, target, result: ScanResult) -> None:
    method, url, params, name = target
    token = "pvs" + secrets.token_hex(4)
    probe = f"{token}\"'<{token}>"          # inert: not a real tag or script
    response = send(client, method, url, {**params, name: probe})
    if response is None or "html" not in response.headers.get("Content-Type", "").lower():
        return
    if f"<{token}>" in response.text:
        result.add(Finding(
            "Reflected cross-site scripting (XSS)", "High", describe(method, url, name),
            "A harmless test tag was returned without HTML encoding.",
            "Encode output for its HTML context and add a Content-Security-Policy.",
        ))


def test_sql_error(client: Client, target, result: ScanResult) -> None:
    method, url, params, name = target
    baseline = send(client, method, url, params)
    probed = send(client, method, url, {**params, name: f"{params.get(name, '')}'"})
    if baseline is None or probed is None:
        return
    match = SQL_ERRORS.search(probed.text)
    if match and not SQL_ERRORS.search(baseline.text):
        result.add(Finding(
            "Possible SQL injection (database error)", "High", describe(method, url, name),
            f"Adding one quote produced a database error: '{match.group(0)}'",
            "Use parameterised queries and hide database errors from users.",
        ))


def test_open_redirect(client: Client, target, result: ScanResult) -> None:
    method, url, params, name = target
    if method != "get" or name.lower() not in REDIRECT_NAMES:
        return
    marker = "https://redirect-test.invalid/"      # reserved domain, never resolves
    response = send(client, method, url, {**params, name: marker})
    if response is not None and response.headers.get("Location", "").startswith(marker):
        result.add(Finding(
            "Open redirect", "Medium", describe(method, url, name),
            "The server redirected to an external address supplied in the request.",
            "Allow only relative paths or a fixed list of destinations.",
        ))


def run_injection_checks(client: Client, crawl: CrawlResult, result: ScanResult,
                         test_post: bool = False) -> None:
    for target in collect_targets(crawl, test_post):
        for check in (test_xss, test_sql_error, test_open_redirect):
            check(client, target, result)
