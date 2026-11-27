"""Breadth-first crawler that collects pages and HTML forms."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from .http import Client

# Links that could change state or end a session are never requested.
UNSAFE_WORDS = ("logout", "signout", "log-out", "delete", "remove", "destroy", "reset")


@dataclass(frozen=True)
class Form:
    page: str
    action: str
    method: str
    inputs: tuple[tuple[str, str, str], ...]   # (name, type, default value)


@dataclass
class CrawlResult:
    pages: dict = field(default_factory=dict)  # url -> response
    forms: list[Form] = field(default_factory=list)


def is_safe_link(url: str) -> bool:
    parts = urlsplit(url)
    text = f"{parts.path}?{parts.query}".lower()
    return not any(word in text for word in UNSAFE_WORDS)


def signature(url: str) -> tuple:
    """Pages differing only in parameter values count as the same page."""
    parts = urlsplit(url)
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    return parts.path or "/", tuple(names)


def parse_forms(page_url: str, soup: BeautifulSoup) -> list[Form]:
    forms = []
    for tag in soup.find_all("form"):
        inputs = []
        for field_tag in tag.find_all(["input", "textarea", "select"]):
            name = field_tag.get("name")
            if name:
                kind = (field_tag.get("type") or field_tag.name).lower()
                inputs.append((name, kind, field_tag.get("value") or ""))
        forms.append(Form(
            page_url,
            urljoin(page_url, tag.get("action") or page_url),
            (tag.get("method") or "get").lower(),
            tuple(inputs),
        ))
    return forms


def crawl(client: Client, max_pages: int = 50, errors: list[str] | None = None) -> CrawlResult:
    result = CrawlResult()
    queue = deque([client.base_url])
    seen = {signature(client.base_url)}
    seen_forms = set()

    while queue and len(result.pages) < max_pages:
        url = queue.popleft()
        try:
            response = client.get(url)
        except requests.RequestException as exc:
            if errors is not None:
                errors.append(f"Could not fetch {url}: {type(exc).__name__}")
            continue
        if response is None:
            continue
        result.pages[url] = response
        if "html" not in response.headers.get("Content-Type", "").lower():
            continue

        soup = BeautifulSoup(response.text, "html.parser")
        for form in parse_forms(response.url, soup):
            key = (form.action, form.method, tuple(i[0] for i in form.inputs))
            if key not in seen_forms:
                seen_forms.add(key)
                result.forms.append(form)

        links = [a.get("href") for a in soup.find_all("a", href=True)]
        if response.headers.get("Location"):
            links.append(response.headers["Location"])
        for href in links:
            try:
                link = urldefrag(urljoin(response.url, href.strip()))[0]
            except ValueError:
                continue
            if (client.in_scope(link) and is_safe_link(link)
                    and signature(link) not in seen):
                seen.add(signature(link))
                queue.append(link)
    return result
