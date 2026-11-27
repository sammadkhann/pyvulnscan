"""Passive checks: they only inspect responses and request a few known paths."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

import requests

from .crawler import CrawlResult
from .http import Client
from .models import Finding, ScanResult

SECURITY_HEADERS = {
    "Content-Security-Policy": ("Medium", "Define a Content-Security-Policy to limit script sources."),
    "X-Frame-Options": ("Low", "Send X-Frame-Options: DENY, or use CSP frame-ancestors."),
    "X-Content-Type-Options": ("Low", "Send X-Content-Type-Options: nosniff."),
    "Referrer-Policy": ("Low", "Send Referrer-Policy: strict-origin-when-cross-origin."),
}

# path -> (title, severity, test that confirms the content is the real file)
SENSITIVE_PATHS = {
    "/.env": ("Environment file exposed", "High",
              lambda body: re.search(r"^[A-Z0-9_]{3,}=", body, re.M)),
    "/.git/HEAD": ("Git repository exposed", "High",
                   lambda body: body.startswith("ref: refs/")),
    "/backup/": ("Directory listing enabled", "Medium",
                 lambda body: "<title>Index of" in body),
    "/phpinfo.php": ("PHP information page exposed", "Medium",
                     lambda body: "PHP Version" in body),
    "/server-status": ("Server status page exposed", "Medium",
                       lambda body: "Apache Server Status" in body),
}

CSRF_HINTS = ("csrf", "xsrf", "authenticity_token", "__requestverificationtoken")


def check_transport(client: Client, crawl: CrawlResult, result: ScanResult) -> None:
    if urlsplit(client.base_url).scheme == "http":
        result.add(Finding(
            "Site served over unencrypted HTTP", "Medium", client.base_url,
            "The target URL uses http://.", "Serve the site over HTTPS and redirect HTTP.",
        ))
    for form in crawl.forms:
        has_password = any(kind == "password" for _, kind, _ in form.inputs)
        if has_password and form.action.startswith("http://"):
            result.add(Finding(
                "Password submitted without encryption", "High", form.action,
                f"Password form on {form.page} posts to an http:// URL.",
                "Submit credentials over HTTPS only.",
            ))


def check_headers(client: Client, crawl: CrawlResult, result: ScanResult) -> None:
    """Report site-wide header problems once, using the first page that shows them."""
    site = client.base_url
    https = urlsplit(site).scheme == "https"
    for url, response in crawl.pages.items():
        headers = response.headers
        if "html" not in headers.get("Content-Type", "").lower():
            continue
        wanted = dict(SECURITY_HEADERS)
        if https:
            wanted["Strict-Transport-Security"] = (
                "Medium", "Send Strict-Transport-Security with a long max-age.")
        if "frame-ancestors" in headers.get("Content-Security-Policy", ""):
            wanted.pop("X-Frame-Options")
        for name, (severity, fix) in wanted.items():
            if name not in headers:
                result.add(Finding(f"Missing security header: {name}", severity, site,
                                   f"First seen on {url}", fix))
        server = headers.get("Server", "")
        if re.search(r"\d+\.\d+", server) or headers.get("X-Powered-By"):
            result.add(Finding(
                "Server technology disclosed in headers", "Low", site,
                f"Server: {server or '-'}; X-Powered-By: {headers.get('X-Powered-By', '-')}",
                "Remove version details from response headers.",
            ))


def check_cookies(client: Client, crawl: CrawlResult, result: ScanResult) -> None:
    https = urlsplit(client.base_url).scheme == "https"
    for url, response in crawl.pages.items():
        raw = getattr(response.raw, "headers", None)
        if raw is None or not hasattr(raw, "getlist"):
            continue
        for header in raw.getlist("Set-Cookie"):
            name = header.split("=", 1)[0].strip()
            attributes = {p.split("=")[0].strip().lower() for p in header.split(";")[1:]}
            missing = [label for label, key in (("HttpOnly", "httponly"), ("SameSite", "samesite"))
                       if key not in attributes]
            if https and "secure" not in attributes:
                missing.append("Secure")
            if missing:
                result.add(Finding(
                    f"Cookie '{name}' lacks {', '.join(missing)}", "Medium", client.base_url,
                    f"Set on {url}", "Set the missing cookie attributes.",
                ))


def check_csrf(crawl: CrawlResult, result: ScanResult) -> None:
    for form in crawl.forms:
        if form.method != "post":
            continue
        names = [name.lower() for name, _, _ in form.inputs]
        if not any(hint in name for name in names for hint in CSRF_HINTS):
            result.add(Finding(
                "POST form without visible CSRF token", "Medium", form.action,
                f"Form on {page_path(form.page)} has fields: {', '.join(names) or 'none'}. "
                "Heuristic: confirm manually.",
                "Add a per-session anti-CSRF token and use SameSite cookies.",
            ))


def page_path(url: str) -> str:
    return urlsplit(url).path or "/"


def check_sensitive_paths(client: Client, result: ScanResult) -> None:
    for path, (title, severity, confirms) in SENSITIVE_PATHS.items():
        url = urljoin(client.base_url, path)
        try:
            response = client.get(url, max_redirects=0)
        except requests.RequestException:
            continue
        if response is not None and response.status_code == 200 and confirms(response.text):
            # Only the fact of exposure is recorded, never the file's contents.
            result.add(Finding(title, severity, url, "HTTP 200 with matching content.",
                               "Remove the file or block access to it in the web server."))


def check_methods(client: Client, result: ScanResult) -> None:
    try:
        response = client.request("OPTIONS", client.base_url, max_redirects=0)
    except requests.RequestException:
        return
    if response is None:
        return
    allowed = {m.strip().upper() for m in response.headers.get("Allow", "").split(",")}
    risky = sorted(allowed & {"PUT", "DELETE", "TRACE", "CONNECT"})
    if risky:
        result.add(Finding(
            "Risky HTTP methods advertised", "Low", client.base_url,
            f"Allow header lists: {', '.join(risky)}", "Disable methods that are not needed.",
        ))
