"""Authorisation guard: decides whether a target may be scanned."""
from __future__ import annotations

import ipaddress
import socket


class ScopeError(Exception):
    """Raised when a target cannot or must not be scanned."""


def resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise ScopeError(f"Cannot resolve host '{host}': {exc}") from exc
    # IPv4 first, because most lab services listen on IPv4 only.
    infos.sort(key=lambda info: info[0] != socket.AF_INET)
    return list(dict.fromkeys(info[4][0] for info in infos))


def check_scope(host: str, authorized: bool = False) -> str:
    """Return the IP address to scan, or raise ScopeError.

    Loopback and private addresses are allowed. Anything else needs the
    user to confirm permission explicitly (the --authorized flag).
    """
    addresses = resolve(host)
    public = [a for a in addresses if not ipaddress.ip_address(a.split("%")[0]).is_private]
    if public and not authorized:
        raise ScopeError(
            f"'{host}' resolves to a public address ({public[0]}). Scan it only if you "
            "have written permission from its owner, then add --authorized."
        )
    return addresses[0]
