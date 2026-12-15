"""HTTP protocol probing helpers."""

import ipaddress
import re
import socket

from modules.probes.generic import send_probe_and_grab_banner
from modules.target import normalize_host_identity


def _format_host_header(target_host: str, port: int | None = None) -> str:
    target_host = normalize_host_identity(target_host)
    host = target_host
    try:
        if ipaddress.ip_address(target_host).version == 6:
            host = f"[{target_host}]"
    except ValueError:
        pass
    if port is not None and port not in (80, 443):
        host = f"{host}:{port}"
    return host


def build_http_head_request(target_host: str, port: int | None = None) -> bytes:
    """Build a minimal HTTP HEAD request for banner discovery."""
    host = _format_host_header(target_host, port)
    return (
        "HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: hylianscan\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def build_http_get_request(target_host: str, port: int | None = None) -> bytes:
    """Build a bounded HTTP GET fallback request when HEAD is rejected (405/501)."""
    host = _format_host_header(target_host, port)
    return (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: hylianscan\r\n"
        "Accept: */*\r\n"
        "Range: bytes=0-0\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def http_needs_get_fallback(banner: str | None) -> bool:
    """Return True when an HTTP HEAD response indicates HEAD is unsupported."""
    if not banner:
        return False
    first_line = banner.splitlines()[0].strip()
    match = re.match(r"^HTTP/\S+\s+(\d{3})(?:\s|$)", first_line)
    return bool(match and int(match.group(1)) in {405, 501})


def grab_http_banner(client: socket.socket, target_host: str, port: int | None = None) -> str | None:
    """Actively request HTTP headers from a web service."""
    return send_probe_and_grab_banner(
        client,
        build_http_head_request(target_host, port),
        end_marker=b"\r\n\r\n",
        preserve_lines=True,
    )
