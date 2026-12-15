"""Post-scan tool recommendation engine for Hylianscan (-r / --recommender).

Analyzes native TCP scan results (open ports, banners, TLS metadata, probe
evidence) and emits prioritized, context-aware next-step tool suggestions.

Design principles:
  - Zero runtime dependencies (stdlib only).
  - Evidence-driven: recommendations cite the specific port/banner/header
    that triggered them.  No speculation without evidence.
  - OPSEC-tagged: every suggestion carries an opsec level so the operator
    can filter by engagement rules.
  - Portable commands: placeholders {ip}, {port}, {host}, {url}, {vhost}
    are resolved per finding; IPv6 addresses get brackets.
"""

from __future__ import annotations

import shutil
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Any

from core.terminal import escape_controls, wrap_report
from modules.probes.registry import HTTPS_PORTS, HTTP_PORTS
from modules.target import is_ip_address


# ---------------------------------------------------------------------------
# OPSEC levels (ascending intrusiveness)
# ---------------------------------------------------------------------------
OPSEC_PASSIVE = "passive"          # no traffic to target
OPSEC_SAFE_READ = "safe_read"      # read-only connections (banner grabs, GETs)
OPSEC_ENUMERATION = "enumeration"  # directory/user/vhost enumeration
OPSEC_FUZZING = "fuzzing"          # active input testing
OPSEC_INTRUSIVE = "intrusive"      # exploitation attempts

OPSEC_ORDER = [OPSEC_PASSIVE, OPSEC_SAFE_READ, OPSEC_ENUMERATION, OPSEC_FUZZING, OPSEC_INTRUSIVE]


# ---------------------------------------------------------------------------
# Tool catalog — each entry maps to one installable binary
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ToolSuggestion:
    """One recommended tool invocation with context."""

    tool: str
    command: str
    reason: str
    opsec: str
    evidence_port: int | None = None
    evidence_service: str | None = None
    priority: int = 50  # lower = more important
    available: bool | None = None  # filled at render time


@dataclass
class RecommendationReport:
    """Collected recommendations for one target."""

    target_host: str
    resolved_ip: str
    suggestions: list[ToolSuggestion] = field(default_factory=list)
    profiles: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Port/service -> profile detection
# ---------------------------------------------------------------------------
_AD_DOMAIN_CONTROLLER_PORTS = {88, 389, 445, 636}
_MAIL_SERVER_PORTS = {25, 110, 143, 465, 587, 993, 995}
_DATABASE_PORTS = {1433, 3306, 5432, 6379, 27017}


def _detect_profiles(open_ports: set[int]) -> list[str]:
    """Identify high-level target profiles from port combinations."""
    profiles: list[str] = []
    if open_ports >= {88, 389, 445}:
        profiles.append("Active Directory Domain Controller")
    if open_ports >= {25} and open_ports & {110, 143, 993, 995}:
        profiles.append("Mail Server")
    if open_ports & {80, 443, 8080, 8443}:
        profiles.append("Web Server")
    if open_ports & _DATABASE_PORTS:
        profiles.append("Database Server")
    if open_ports & {21, 22, 2222}:
        profiles.append("Remote Access")
    return profiles


# ---------------------------------------------------------------------------
# Evidence extractors
# ---------------------------------------------------------------------------
def _extract_server_header(banner: str | None) -> str | None:
    if not banner:
        return None
    for line in banner.replace("\r\n", "\n").split("\n"):
        lower = line.lower()
        if lower.startswith("server:"):
            return line.split(":", 1)[1].strip()
    return None


def _is_cloudflare(banner: str | None) -> bool:
    if not banner:
        return False
    lower = banner.lower()
    return "cf-ray:" in lower or "server: cloudflare" in lower


def _has_wordpress_hint(banner: str | None) -> bool:
    if not banner:
        return False
    lower = banner.lower()
    return "x-powered-by: php" in lower or "wp-" in lower or "wordpress" in lower


def _extract_tls_sans(tls_data: dict[str, Any] | None) -> list[str]:
    """Extract Subject Alternative Names from TLS certificate evidence."""
    if not tls_data or not isinstance(tls_data, dict):
        return []
    cert = tls_data.get("certificate")
    if not isinstance(cert, dict):
        return []
    sans = cert.get("san") or cert.get("subject_alt_names") or []
    if isinstance(sans, dict):
        sans = sans.get("dns_names", [])
    return [str(s) for s in sans if isinstance(s, str) and s.strip()]


# ---------------------------------------------------------------------------
# Recommendation rules
# ---------------------------------------------------------------------------
def _build_host_label(ip: str) -> str:
    """Format IP for use in commands (bracket IPv6)."""
    return f"[{ip}]" if ":" in ip and not ip.startswith("[") else ip


def _generate_web_recommendations(
    port: int,
    host: str,
    ip: str,
    banner: str | None,
    tls_data: dict[str, Any] | None,
    target_host: str,
) -> list[ToolSuggestion]:
    """Generate recommendations for HTTP/HTTPS services."""
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)
    scheme = "https" if port in HTTPS_PORTS else "http"
    default_port = 443 if scheme == "https" else 80
    port_suffix = "" if port == default_port else f":{port}"
    url = f"{scheme}://{_build_host_label(target_host)}{port_suffix}"

    is_cf = _is_cloudflare(banner)
    rate_flag = " -rl 10 -t 5" if is_cf else ""

    # ffuf directory enumeration
    suggestions.append(ToolSuggestion(
        tool="ffuf",
        command=f"ffuf -u {url}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc all -fc 404{rate_flag}",
        reason=f"Directory enumeration on {scheme}:{port}",
        opsec=OPSEC_ENUMERATION,
        evidence_port=port,
        evidence_service=scheme,
        priority=20,
    ))

    # nuclei
    suggestions.append(ToolSuggestion(
        tool="nuclei",
        command=f"nuclei -u {url} -severity medium,high,critical -rl 50",
        reason=f"Template-based vulnerability detection on {scheme}:{port}",
        opsec=OPSEC_SAFE_READ,
        evidence_port=port,
        evidence_service=scheme,
        priority=15,
    ))

    # WordPress detection
    if _has_wordpress_hint(banner):
        suggestions.append(ToolSuggestion(
            tool="wpscan",
            command=f"wpscan --url {url} --enumerate vp,vt,u --detection-mode mixed",
            reason="WordPress indicators detected in HTTP headers",
            opsec=OPSEC_ENUMERATION,
            evidence_port=port,
            evidence_service="wordpress",
            priority=10,
        ))

    # TLS analysis (testssl)
    if scheme == "https":
        suggestions.append(ToolSuggestion(
            tool="testssl.sh",
            command=f"testssl.sh --sneaky {target_host}:{port}",
            reason=f"TLS configuration audit on port {port}",
            opsec=OPSEC_SAFE_READ,
            evidence_port=port,
            evidence_service="tls",
            priority=35,
        ))

    # VHost enumeration from TLS SANs
    sans = _extract_tls_sans(tls_data)
    for san in sans[:5]:
        clean = san.replace("*.", "").strip()
        if clean and re.fullmatch(r"[A-Za-z0-9.-]+", clean) and clean != target_host:
            suggestions.append(ToolSuggestion(
                tool="ffuf",
                command=f"ffuf -u {scheme}://{ip_label}{port_suffix} -H 'Host: FUZZ.{clean}' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -mc all -fc 404{rate_flag}",
                reason=f"VHost enumeration via TLS SAN: {san}",
                opsec=OPSEC_ENUMERATION,
                evidence_port=port,
                evidence_service="vhost",
                priority=25,
            ))
            break  # one VHost suggestion per port

    # Cloudflare bypass hint
    if is_cf:
        suggestions.append(ToolSuggestion(
            tool="curl",
            command=f"curl -sk -H 'Host: {target_host}' https://{ip_label}{port_suffix}/ -o /dev/null -w '%{{http_code}}'",
            reason="CDN/WAF detected (Cloudflare); test direct IP access",
            opsec=OPSEC_SAFE_READ,
            evidence_port=port,
            evidence_service="cdn_bypass",
            priority=30,
        ))

    return suggestions


def _generate_ssh_recommendations(port: int, host: str, ip: str, banner: str | None) -> list[ToolSuggestion]:
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)
    suggestions.append(ToolSuggestion(
        tool="ssh-audit",
        command=f"ssh-audit -p {port} {ip_label}",
        reason=f"SSH configuration audit on port {port}",
        opsec=OPSEC_SAFE_READ,
        evidence_port=port,
        evidence_service="ssh",
        priority=30,
    ))
    return suggestions


def _generate_smtp_recommendations(port: int, host: str, ip: str, banner: str | None) -> list[ToolSuggestion]:
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)
    suggestions.append(ToolSuggestion(
        tool="swaks",
        command=f"swaks --to test@{host} --from test@{host} --server {ip_label} --port {port} --ehlo test.local",
        reason=f"SMTP relay/auth test on port {port}",
        opsec=OPSEC_SAFE_READ,
        evidence_port=port,
        evidence_service="smtp",
        priority=30,
    ))
    return suggestions


def _generate_ad_recommendations(
    open_ports: set[int],
    host: str,
    ip: str,
    all_banners: dict[int, str | None],
) -> list[ToolSuggestion]:
    """Generate Active Directory recon recommendations."""
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)

    if 389 in open_ports or 636 in open_ports:
        ldap_port = 636 if 636 in open_ports else 389
        suggestions.append(ToolSuggestion(
            tool="ldapsearch",
            command=f"ldapsearch -x -H ldap://{ip_label}:{ldap_port} -b '' -s base namingContexts",
            reason="LDAP anonymous bind enumeration (AD base context)",
            opsec=OPSEC_SAFE_READ,
            evidence_port=ldap_port,
            evidence_service="ldap",
            priority=10,
        ))

    if 88 in open_ports:
        suggestions.append(ToolSuggestion(
            tool="kerbrute",
            command=f"kerbrute userenum --dc {ip_label} -d {host} /usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt",
            reason="Kerberos user enumeration (pre-auth not required)",
            opsec=OPSEC_ENUMERATION,
            evidence_port=88,
            evidence_service="kerberos",
            priority=10,
        ))

    if 445 in open_ports:
        suggestions.append(ToolSuggestion(
            tool="nxc",
            command=f"nxc smb {ip_label} -u '' -p '' --shares",
            reason="SMB null-session share enumeration",
            opsec=OPSEC_SAFE_READ,
            evidence_port=445,
            evidence_service="smb",
            priority=10,
        ))

    if 636 in open_ports:
        suggestions.append(ToolSuggestion(
            tool="certipy",
            command=f"certipy find -u '' -p '' -dc-ip {ip_label} -stdout",
            reason="ADCS certificate template enumeration",
            opsec=OPSEC_ENUMERATION,
            evidence_port=636,
            evidence_service="ldaps",
            priority=15,
        ))

    return suggestions


def _generate_dns_recommendations(port: int, host: str, ip: str) -> list[ToolSuggestion]:
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)
    suggestions.append(ToolSuggestion(
        tool="dig",
        command=f"dig @{ip_label} {host} ANY +norecurse",
        reason=f"DNS zone query on port {port}",
        opsec=OPSEC_SAFE_READ,
        evidence_port=port,
        evidence_service="dns",
        priority=25,
    ))
    suggestions.append(ToolSuggestion(
        tool="dig",
        command=f"dig @{ip_label} {host} AXFR",
        reason="DNS zone transfer attempt",
        opsec=OPSEC_ENUMERATION,
        evidence_port=port,
        evidence_service="dns",
        priority=20,
    ))
    return suggestions


def _generate_database_recommendations(
    port: int,
    host: str,
    ip: str,
    banner: str | None,
) -> list[ToolSuggestion]:
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)

    if port == 3306:
        suggestions.append(ToolSuggestion(
            tool="nxc",
            command=f"nxc mysql {ip_label} -u root -p '' --port {port}",
            reason="MySQL authentication check (empty password)",
            opsec=OPSEC_SAFE_READ,
            evidence_port=port,
            evidence_service="mysql",
            priority=15,
        ))
    elif port == 5432:
        suggestions.append(ToolSuggestion(
            tool="nxc",
            command=f"nxc postgres {ip_label} -u postgres -p '' --port {port}",
            reason="PostgreSQL authentication check (empty password)",
            opsec=OPSEC_SAFE_READ,
            evidence_port=port,
            evidence_service="postgresql",
            priority=15,
        ))
    elif port == 1433:
        suggestions.append(ToolSuggestion(
            tool="nxc",
            command=f"nxc mssql {ip_label} -u sa -p '' --port {port}",
            reason="MSSQL authentication check",
            opsec=OPSEC_SAFE_READ,
            evidence_port=port,
            evidence_service="mssql",
            priority=15,
        ))
    elif port == 6379:
        suggestions.append(ToolSuggestion(
            tool="redis-cli",
            command=f"redis-cli -h {ip_label} -p {port} INFO server",
            reason="Redis unauthenticated access check",
            opsec=OPSEC_SAFE_READ,
            evidence_port=port,
            evidence_service="redis",
            priority=10,
        ))

    return suggestions


def _generate_ftp_recommendations(port: int, host: str, ip: str, banner: str | None) -> list[ToolSuggestion]:
    suggestions: list[ToolSuggestion] = []
    ip_label = _build_host_label(ip)
    suggestions.append(ToolSuggestion(
        tool="nxc",
        command=f"nxc ftp {ip_label} -u anonymous -p '' --port {port}",
        reason="FTP anonymous login check",
        opsec=OPSEC_SAFE_READ,
        evidence_port=port,
        evidence_service="ftp",
        priority=20,
    ))
    return suggestions


# Port-to-service mapping for non-registry ports
_EXTRA_SERVICE_PORTS: dict[str, set[int]] = {
    "ssh": {22, 2222},
    "dns": {53},
    "smtp": {25, 587},
    "ftp": {21, 2121},
    "database": {1433, 3306, 5432, 6379, 27017},
}


# ---------------------------------------------------------------------------
# Main engine
# ---------------------------------------------------------------------------
def build_recommendations(
    scan_result: Any,
    *,
    internetdb_record: Any | None = None,
) -> RecommendationReport:
    """Build a prioritized recommendation report from scan evidence.

    Args:
        scan_result: A ``ScanResult`` from ``modules.tcp_scanner``.
        internetdb_record: Optional ``InternetDBRecord`` from ``modules.internetdb``.

    Returns:
        ``RecommendationReport`` with deduplicated, prioritized suggestions.
    """
    target_host = scan_result.target_host
    resolved_ip = scan_result.resolved_ip
    if not re.fullmatch(r"[A-Za-z0-9_.:%-]+", target_host) or target_host.startswith("-"):
        raise ValueError("Invalid recommendation target host.")
    if not is_ip_address(resolved_ip):
        raise ValueError("Invalid recommendation IP address.")
    report = RecommendationReport(target_host=target_host, resolved_ip=resolved_ip)

    endpoints: dict[str, list[Any]] = defaultdict(list)
    for finding in scan_result.open_ports:
        address = finding.address or resolved_ip
        if finding.scope_id and "%" not in address:
            address = f"{address}%{finding.scope_id}"
        endpoints[address].append(finding)
    if len(endpoints) > 1 or (endpoints and resolved_ip not in endpoints):
        for address, findings in endpoints.items():
            child = build_recommendations(replace(
                scan_result, resolved_ip=address, open_ports=tuple(findings)
            ))
            report.suggestions.extend(child.suggestions)
            report.profiles.extend(p for p in child.profiles if p not in report.profiles)
        report.suggestions = sorted(
            dict.fromkeys(report.suggestions), key=lambda s: (s.priority, s.tool)
        )
        return report

    open_port_numbers: set[int] = set()
    banners: dict[int, str | None] = {}
    tls_data_map: dict[int, dict[str, Any] | None] = {}

    for finding in scan_result.open_ports:
        port = finding.port
        open_port_numbers.add(port)
        banners[port] = getattr(finding, "banner", None)
        tls_data_map[port] = getattr(finding, "tls", None)

    # Detect target profiles
    report.profiles = _detect_profiles(open_port_numbers)

    # Per-port recommendations
    for port in sorted(open_port_numbers):
        banner = banners.get(port)
        tls = tls_data_map.get(port)

        # Web services
        if port in HTTP_PORTS or port in HTTPS_PORTS:
            report.suggestions.extend(
                _generate_web_recommendations(port, target_host, resolved_ip, banner, tls, target_host)
            )

        # SSH
        if port in _EXTRA_SERVICE_PORTS["ssh"]:
            report.suggestions.extend(
                _generate_ssh_recommendations(port, target_host, resolved_ip, banner)
            )

        # SMTP
        if port in _EXTRA_SERVICE_PORTS["smtp"]:
            report.suggestions.extend(
                _generate_smtp_recommendations(port, target_host, resolved_ip, banner)
            )

        # DNS
        if port in _EXTRA_SERVICE_PORTS["dns"]:
            report.suggestions.extend(
                _generate_dns_recommendations(port, target_host, resolved_ip)
            )

        # FTP
        if port in _EXTRA_SERVICE_PORTS["ftp"]:
            report.suggestions.extend(
                _generate_ftp_recommendations(port, target_host, resolved_ip, banner)
            )

        # Database
        if port in _EXTRA_SERVICE_PORTS["database"]:
            report.suggestions.extend(
                _generate_database_recommendations(port, target_host, resolved_ip, banner)
            )

    # Multi-port AD profile
    if open_port_numbers >= {88, 389, 445}:
        report.suggestions.extend(
            _generate_ad_recommendations(open_port_numbers, target_host, resolved_ip, banners)
        )

    # Passive subdomain discovery (always useful for domains)
    if not is_ip_address(target_host):
        report.suggestions.append(ToolSuggestion(
            tool="subfinder",
            command=f"subfinder -d {target_host} -silent | sort -u",
            reason="Passive subdomain enumeration for attack surface discovery",
            opsec=OPSEC_PASSIVE,
            priority=5,
        ))

    # InternetDB enrichment hint
    if internetdb_record is not None:
        status = getattr(internetdb_record, "status", "")
        if status == "completed":
            idb_ports = set(getattr(internetdb_record, "ports", ()))
            new_ports = idb_ports - open_port_numbers
            if new_ports:
                port_list = ",".join(str(p) for p in sorted(new_ports)[:20])
                report.suggestions.append(ToolSuggestion(
                    tool="hylianscan",
                    command=f"hylianscan {target_host} -p {port_list} --verbose --json-output",
                    reason=f"InternetDB reports {len(new_ports)} additional indexed port(s) not in current scan scope",
                    opsec=OPSEC_SAFE_READ,
                    priority=18,
                ))
            idb_vulns = getattr(internetdb_record, "vulns", ())
            if idb_vulns:
                cve_list = ", ".join(idb_vulns[:5])
                extra = f" (+{len(idb_vulns) - 5} more)" if len(idb_vulns) > 5 else ""
                report.suggestions.append(ToolSuggestion(
                    tool="nuclei",
                    command=f"nuclei -u {target_host} -id {','.join(idb_vulns[:10])} -rl 20",
                    reason=f"InternetDB passive CVE hints: {cve_list}{extra} (unverified)",
                    opsec=OPSEC_SAFE_READ,
                    priority=12,
                ))

    # Deduplicate by (tool, command)
    seen: set[tuple[str, str]] = set()
    unique: list[ToolSuggestion] = []
    for s in report.suggestions:
        key = (s.tool, s.command)
        if key not in seen:
            seen.add(key)
            unique.append(s)
    report.suggestions = sorted(unique, key=lambda s: (s.priority, OPSEC_ORDER.index(s.opsec) if s.opsec in OPSEC_ORDER else 99, s.tool))

    return report


# ---------------------------------------------------------------------------
# Availability check
# ---------------------------------------------------------------------------
def check_tool_availability(report: RecommendationReport) -> RecommendationReport:
    """Fill the ``available`` field on each suggestion via ``shutil.which``."""
    cache: dict[str, bool] = {}
    updated: list[ToolSuggestion] = []
    for s in report.suggestions:
        if s.tool not in cache:
            cache[s.tool] = shutil.which(s.tool) is not None
        updated.append(ToolSuggestion(
            tool=s.tool,
            command=s.command,
            reason=s.reason,
            opsec=s.opsec,
            evidence_port=s.evidence_port,
            evidence_service=s.evidence_service,
            priority=s.priority,
            available=cache[s.tool],
        ))
    report.suggestions = updated
    return report


# ---------------------------------------------------------------------------
# Terminal formatting
# ---------------------------------------------------------------------------
_OPSEC_LABELS = {
    OPSEC_PASSIVE: "PASSIVE",
    OPSEC_SAFE_READ: "SAFE-READ",
    OPSEC_ENUMERATION: "ENUM",
    OPSEC_FUZZING: "FUZZ",
    OPSEC_INTRUSIVE: "INTRUSIVE",
}


def format_recommendations(report: RecommendationReport) -> str:
    """Format recommendations for terminal display."""
    lines = [
        "[+] RECOMMENDED NEXT STEPS",
        f"Target    : {report.target_host} ({report.resolved_ip})",
    ]
    if report.profiles:
        lines.append(f"Profiles  : {', '.join(report.profiles)}")
    lines.append(f"Suggestions: {len(report.suggestions)}")
    lines.append("")

    for idx, s in enumerate(report.suggestions, start=1):
        opsec_label = _OPSEC_LABELS.get(s.opsec, s.opsec.upper())
        avail = ""
        if s.available is not None:
            avail = " [installed]" if s.available else " [not found]"
        port_note = f" (port {s.evidence_port})" if s.evidence_port else ""
        lines.append(f"  {idx:>2}. [{opsec_label}]{avail}{port_note} {s.reason}")
        lines.append(f"      $ {s.command}")

    return wrap_report(escape_controls("\n".join(lines), multiline=True))


def format_recommendations_markdown(report: RecommendationReport) -> str:
    """Format recommendations as Markdown for next_steps.md."""
    lines = [
        f"# Recommended Next Steps — {report.target_host}",
        "",
        f"**Resolved IP:** `{report.resolved_ip}`",
    ]
    if report.profiles:
        lines.append(f"**Detected Profiles:** {', '.join(report.profiles)}")
    lines.append("")
    lines.append("| # | OPSEC | Tool | Reason | Command |")
    lines.append("|---|-------|------|--------|---------|")

    for idx, s in enumerate(report.suggestions, start=1):
        opsec_label = _OPSEC_LABELS.get(s.opsec, s.opsec.upper())
        avail = "✓" if s.available else ("✗" if s.available is False else "?")
        cmd = s.command.replace("|", "\\|")
        reason = s.reason.replace("|", "\\|")
        lines.append(f"| {idx} | {opsec_label} | {s.tool} ({avail}) | {reason} | `{cmd}` |")

    lines.append("")
    lines.append("---")
    lines.append("*Generated by Hylianscan Recommender. Commands use common tool defaults; "
                 "adjust wordlists, timeouts, and credentials for your engagement.*")
    return "\n".join(lines)


def to_dict(report: RecommendationReport) -> dict[str, Any]:
    """Serialize recommendations for JSON export."""
    return {
        "target_host": report.target_host,
        "resolved_ip": report.resolved_ip,
        "profiles": report.profiles,
        "suggestions": [
            {
                "tool": s.tool,
                "command": s.command,
                "reason": s.reason,
                "opsec": s.opsec,
                "evidence_port": s.evidence_port,
                "evidence_service": s.evidence_service,
                "priority": s.priority,
                "available": s.available,
            }
            for s in report.suggestions
        ],
    }
