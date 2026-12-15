"""Passive IP enrichment via Shodan's keyless InternetDB API (pure stdlib)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import ipaddress
import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from core.terminal import escape_controls, wrap_report


INTERNETDB_URL_TEMPLATE = "https://internetdb.shodan.io/{ip}"
DEFAULT_INTERNETDB_TIMEOUT = 8.0


@dataclass(frozen=True)
class InternetDBRecord:
    """Passive Shodan InternetDB observation for one IP address."""

    ip: str
    status: str
    ports: tuple[int, ...] = ()
    hostnames: tuple[str, ...] = ()
    cpes: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    vulns: tuple[str, ...] = ()
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ip": self.ip,
            "status": self.status,
            "ports": list(self.ports),
            "hostnames": list(self.hostnames),
            "cpes": list(self.cpes),
            "tags": list(self.tags),
            "vulns": list(self.vulns),
        }
        if self.reason:
            payload["reason"] = self.reason
        return payload


def query_internetdb_ip(
    ip_value: str,
    *,
    timeout: float = DEFAULT_INTERNETDB_TIMEOUT,
) -> InternetDBRecord:
    """Query Shodan InternetDB for one public IP, never leaking private/lab addresses."""
    host = ip_value.split("%", 1)[0].strip()
    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError:
        return InternetDBRecord(host, "invalid", reason="Not a valid IP literal.")

    if not parsed_ip.is_global:
        return InternetDBRecord(
            str(parsed_ip),
            "skipped_non_global",
            reason="Private, loopback, or reserved address skipped to prevent scope leakage.",
        )

    request = Request(
        INTERNETDB_URL_TEMPLATE.format(ip=str(parsed_ip)),
        headers={"User-Agent": "hylianscan/1.0", "Accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read(262144).decode("utf-8", errors="replace")
    except HTTPError as error:
        if error.code == 404:
            return InternetDBRecord(
                str(parsed_ip),
                "not_indexed",
                reason="No Shodan InternetDB observations recorded for this IP.",
            )
        return InternetDBRecord(
            str(parsed_ip),
            "failed",
            reason=f"HTTP {error.code} from InternetDB.",
        )
    except (URLError, TimeoutError, OSError) as error:
        return InternetDBRecord(
            str(parsed_ip),
            "failed",
            reason=f"InternetDB request failed: {error}",
        )

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return InternetDBRecord(
            str(parsed_ip),
            "failed",
            reason="Malformed JSON returned by InternetDB.",
        )
    if not isinstance(data, dict):
        return InternetDBRecord(
            str(parsed_ip),
            "failed",
            reason="Unexpected InternetDB payload shape.",
        )

    ports = tuple(sorted({int(p) for p in (data.get("ports") or []) if isinstance(p, int) and 1 <= p <= 65535}))
    hostnames = tuple(str(h) for h in (data.get("hostnames") or []) if isinstance(h, str) and h.strip())
    cpes = tuple(str(c) for c in (data.get("cpes") or []) if isinstance(c, str) and c.strip())
    tags = tuple(str(t) for t in (data.get("tags") or []) if isinstance(t, str) and t.strip())
    vulns = tuple(str(v) for v in (data.get("vulns") or []) if isinstance(v, str) and v.strip())

    return InternetDBRecord(
        ip=str(parsed_ip),
        status="completed",
        ports=ports,
        hostnames=hostnames,
        cpes=cpes,
        tags=tags,
        vulns=vulns,
    )


def query_internetdb_for_addresses(
    addresses: Iterable[str],
    *,
    timeout: float = DEFAULT_INTERNETDB_TIMEOUT,
) -> tuple[InternetDBRecord, ...]:
    """Query InternetDB sequentially for deduplicated IP addresses."""
    seen: set[str] = set()
    records: list[InternetDBRecord] = []
    for raw in addresses:
        clean = raw.split("%", 1)[0].strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)
        records.append(query_internetdb_ip(clean, timeout=timeout))
    return tuple(records)


def format_internetdb_summary(records: Sequence[InternetDBRecord]) -> str:
    """Format passive InternetDB observations without claiming live exploitability."""
    lines = ["[+] SHODAN INTERNETDB (PASSIVE IP OBSERVATIONS)"]
    for record in records:
        lines.append(f"Address         : {record.ip} ({record.status})")
        if record.reason:
            lines.append(f"  Note          : {record.reason}")
        if record.ports:
            lines.append(f"  Indexed ports : {', '.join(str(p) for p in record.ports)}")
        if record.hostnames:
            lines.append(f"  Hostnames     : {', '.join(record.hostnames[:8])}")
        if record.tags:
            lines.append(f"  Tags          : {', '.join(record.tags[:8])}")
        if record.cpes:
            lines.append(f"  CPEs          : {', '.join(record.cpes[:6])}")
        if record.vulns:
            preview = ", ".join(record.vulns[:10])
            extra = f" (+{len(record.vulns) - 10} more in JSON)" if len(record.vulns) > 10 else ""
            lines.append(f"  Unverified CVE: {preview}{extra} (passive version hint only)")
    return wrap_report(escape_controls("\n".join(lines), multiline=True))
