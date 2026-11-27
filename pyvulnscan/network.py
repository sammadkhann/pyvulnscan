"""Multithreaded TCP connect scanner with simple service identification."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from .models import Finding, OpenPort, ScanResult

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
    445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3306: "mysql", 3389: "rdp", 5000: "http-alt", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

# port -> (severity, reason, fix)
RISKY_PORTS = {
    21: ("Medium", "FTP sends passwords in clear text.", "Use SFTP or FTPS."),
    23: ("High", "Telnet sends the whole session in clear text.", "Disable Telnet and use SSH."),
    139: ("Medium", "NetBIOS exposes host and share information.", "Block it from untrusted networks."),
    445: ("Medium", "SMB is a frequent target of worms.", "Block it from untrusted networks and patch."),
    1433: ("Medium", "Database port is reachable.", "Allow only application servers."),
    3306: ("Medium", "Database port is reachable.", "Allow only application servers."),
    3389: ("Medium", "Remote Desktop is a common brute-force target.", "Put it behind a VPN."),
    5432: ("Medium", "Database port is reachable.", "Allow only application servers."),
    5900: ("Medium", "VNC is often weakly protected.", "Put it behind a VPN."),
    6379: ("High", "Redis is often deployed without authentication.", "Bind to localhost and require a password."),
    9200: ("High", "Elasticsearch may expose data without login.", "Enable security and restrict access."),
    11211: ("High", "Memcached has no authentication by default.", "Bind to localhost."),
    27017: ("High", "MongoDB may allow access without login.", "Enable authentication and restrict access."),
}

HTTP_PORTS = {80, 5000, 8000, 8080}


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8010' or 'common' into a sorted list of ports."""
    if spec.strip().lower() == "common":
        return sorted(SERVICES)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        first, _, last = part.partition("-")
        try:
            start = int(first)
            end = int(last) if last else start
        except ValueError:
            raise ValueError(f"Invalid port specification: '{part}'") from None
        if not (1 <= start <= end <= 65535):
            raise ValueError(f"Port range out of bounds: '{part}'")
        ports.update(range(start, end + 1))
    if not ports:
        raise ValueError("No ports given")
    return sorted(ports)


def grab_banner(sock: socket.socket, port: int, host: str) -> str:
    """Read the greeting a service sends; for HTTP, ask for the headers first."""
    request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
    try:
        if port in HTTP_PORTS:
            sock.sendall(request)
            data = sock.recv(1024)
        else:
            try:
                data = sock.recv(1024)          # services such as SSH speak first
            except socket.timeout:
                sock.sendall(request)           # silent service: try HTTP
                data = sock.recv(1024)
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace")
    if text.startswith("HTTP/"):
        lines = text.split("\r\n")
        server = [ln for ln in lines if ln.lower().startswith("server:")]
        text = " | ".join([lines[0], *server])
    else:
        text = text.strip().split("\n")[0]
    return "".join(c for c in text if c.isprintable())[:120]


def scan_port(ip: str, port: int, timeout: float) -> OpenPort | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = grab_banner(sock, port, ip)
    except OSError:
        return None
    service = SERVICES.get(port, "unknown")
    if banner.startswith("HTTP/") and service == "unknown":
        service = "http"
    elif banner.startswith("SSH-"):
        service = "ssh"
    return OpenPort(port, service, banner)


def scan_network(ip: str, ports: list[int], result: ScanResult,
                 timeout: float = 1.0, workers: int = 100) -> None:
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for found in pool.map(lambda p: scan_port(ip, p, timeout), ports):
            if found is None:
                continue
            result.open_ports.append(found)
            if found.port in RISKY_PORTS:
                severity, reason, fix = RISKY_PORTS[found.port]
                result.add(Finding(
                    f"Risky service exposed: {found.service}", severity,
                    f"{ip}:{found.port}", f"Port {found.port} is open. {reason}", fix,
                ))
            if any(ch.isdigit() for ch in found.banner.replace("HTTP/1.", "")) and (
                    found.banner.startswith("SSH-") or "server:" in found.banner.lower()):
                result.add(Finding(
                    "Service version disclosed in banner", "Low", f"{ip}:{found.port}",
                    found.banner, "Hide version numbers and keep the service patched.",
                ))
