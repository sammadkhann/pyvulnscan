"""A small HTTP client that never leaves the authorised origin."""
from __future__ import annotations

import time
from urllib.parse import urljoin, urlsplit

import requests

from . import __version__

MAX_BYTES = 1_000_000
DEFAULT_PORTS = {"http": 80, "https": 443}


def origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return (parts.scheme, (parts.hostname or "").lower(),
            parts.port or DEFAULT_PORTS.get(parts.scheme))


class Client:
    def __init__(self, base_url: str, timeout: float = 5.0, delay: float = 0.0,
                 verify_tls: bool = True):
        self.base_url = base_url
        self.origin = origin(base_url)
        self.timeout = timeout
        self.delay = delay
        self.session = requests.Session()
        self.session.verify = verify_tls
        self.session.headers["User-Agent"] = f"PyVulnScan/{__version__} (authorised testing)"

    def in_scope(self, url: str) -> bool:
        try:
            return origin(url) == self.origin
        except ValueError:      # malformed port or address
            return False

    def request(self, method: str, url: str, max_redirects: int = 3, **kwargs):
        """Send a request. Redirects are followed only inside the origin."""
        for _ in range(max_redirects + 1):
            if not self.in_scope(url):
                return None
            if self.delay:
                time.sleep(self.delay)
            response = self.session.request(
                method, url, timeout=self.timeout, allow_redirects=False,
                stream=True, **kwargs)
            body = b""
            for chunk in response.iter_content(65536):
                body += chunk
                if len(body) >= MAX_BYTES:
                    break
            response.close()
            response._content = body[:MAX_BYTES]
            location = response.headers.get("Location")
            if not (response.is_redirect and location):
                return response
            next_url = urljoin(url, location)
            if not self.in_scope(next_url):
                return response
            if response.status_code in (301, 302, 303):
                method = "GET"
                kwargs.pop("data", None)
            kwargs.pop("params", None)
            url = next_url
        return response

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)
