"""JSON export helpers for hylianscan scan results."""

import json
from dataclasses import asdict
from core.output import write_text_atomic
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from modules.http_cookies import parse_http_cookies, parse_set_cookie_header
from modules.http_metadata import (
    get_first_header,
    parse_http_response_head,
)
from modules.http_security import build_http_security_observations
from modules.host_discovery import HostDiscoveryResult
from modules.httpx_runner import HttpxResult
from modules.nmap_enrichment import NmapEnrichmentResult
from modules.nmap_xml import (
    NmapAddress,
    NmapPort,
    NmapXmlImport,
    require_single_up_host,
)
from modules.subdomain import ProviderRunResult
from modules.tcp_scanner import PortScanResult, ScanResult
from modules.target import ResolvedAddress, socket_family_for_address
from modules.tls_analysis import build_tls_analysis


def parse_http_metadata(banner: str | None, url: str | None) -> dict[str, Any]:
    """Parse HTTP response metadata while preserving the raw banner elsewhere."""
    metadata: dict[str, Any] = {
        "url": url,
        "protocol": None,
        "status_code": None,
        "reason_phrase": None,
        "server": None,
        "location": None,
        "content_type": None,
        "headers": {},
        "cookies": [],
        "security": {
            "applicable": False,
            "status": "unavailable",
            "headers": {},
            "present": [],
            "missing": [],
            "observations": [],
        },
    }

    response_head = parse_http_response_head(banner)

    if response_head is None:
        return metadata

    headers = response_head.headers

    metadata.update(
        {
            "protocol": response_head.protocol,
            "complete": response_head.complete,
            "status_code": response_head.status_code,
            "reason_phrase": response_head.reason_phrase,
            "server": get_first_header(headers, "server"),
            "location": get_first_header(headers, "location"),
            "content_type": get_first_header(headers, "content-type"),
            "headers": headers,
            "cookies": parse_http_cookies(headers),
            "security": build_http_security_observations(headers, url, complete=response_head.complete),
        }
    )

    return metadata


def build_probe_document(finding: PortScanResult) -> dict[str, Any]:
    """Build structured probe metadata for one open port."""
    probe = getattr(finding, "probe", None)

    if not isinstance(probe, Mapping):
        return {
            "name": "unknown",
            "transport_security": "unknown",
            "method": None,
            "status": "unavailable",
        }

    document = {
        "name": probe.get("name", "unknown"),
        "transport_security": probe.get("transport_security", "unknown"),
        "method": probe.get("method"),
        "status": probe.get("status", "unknown"),
        "error": probe.get("error"),
    }

    if "responses_base64" in probe:
        document["responses_base64"] = probe["responses_base64"]

    starttls = probe.get("starttls")
    if isinstance(starttls, Mapping):
        document["starttls"] = {
            "supported": starttls.get("supported"),
            "attempted": bool(starttls.get("attempted")),
            "upgraded": bool(starttls.get("upgraded")),
            "error": starttls.get("error"),
        }

    return document


def build_port_document(
    finding: PortScanResult,
    target_host: str,
) -> dict[str, Any]:
    """Build one JSON-ready open-port document."""
    tls_metadata = finding.tls or {
        "status": "not_collected",
        "handshake": {},
        "certificate": {},
        "trust": {
            "verified": False,
            "reason": "Certificate chain trust was not evaluated.",
        },
        "error": None,
    }

    document = {
        "port": finding.port,
        "transport": "tcp",
        "status": "open",
        "service": {
            "name": finding.service,
            "source": "port_hint",
        },
        "probe": build_probe_document(finding),
        "banner": {
            "raw": finding.banner,
        },
        "http": parse_http_metadata(finding.banner, finding.web_url),
        "tls": tls_metadata,
        "tls_analysis": build_tls_analysis(tls_metadata, target_host),
        "timing": {
            "response_time_seconds": round(finding.response_time, 6),
        },
    }

    address = getattr(finding, "address", None)
    if address:
        document["address"] = address
        document["address_family"] = getattr(finding, "address_family", None)
        document["scope_id"] = finding.scope_id

    return document


def _scan_addresses(scan_result: ScanResult) -> tuple[ResolvedAddress, ...]:
    """Return scan addresses, retaining compatibility with old result objects."""
    addresses = getattr(scan_result, "addresses", ())

    if addresses:
        return tuple(addresses)

    resolved_ips = getattr(scan_result, "resolved_ips", ()) or (
        scan_result.resolved_ip,
    )
    return tuple(
        ResolvedAddress(
            address=resolved_ip,
            family=socket_family_for_address(resolved_ip),
        )
        for resolved_ip in resolved_ips
    )


def _build_scan_address_document(address: ResolvedAddress) -> dict[str, Any]:
    """Build one resolved-address JSON document."""
    return {
        "address": address.address,
        "family": address.family_name,
        "reverse_dns": address.reverse_dns,
        "scope_id": address.scope_id,
    }


def _scan_findings_by_family(
    scan_result: ScanResult,
) -> tuple[tuple[PortScanResult, ...], tuple[PortScanResult, ...]]:
    """Split findings without requiring legacy result fixtures to be upgraded."""
    ipv4 = getattr(scan_result, "ipv4_open_ports", None)
    ipv6 = getattr(scan_result, "ipv6_open_ports", None)

    if ipv4 is not None and ipv6 is not None:
        return tuple(ipv4), tuple(ipv6)

    return (
        tuple(
            finding
            for finding in scan_result.open_ports
            if getattr(finding, "address_family", None) != "ipv6"
        ),
        tuple(
            finding
            for finding in scan_result.open_ports
            if getattr(finding, "address_family", None) == "ipv6"
        ),
    )


def build_tcp_scan_document(
    scan_result: ScanResult,
    report_filters: Mapping[str, Any] | None = None,
    nmap_enrichment: NmapEnrichmentResult | None = None,
    native_open_port_count: int | None = None,
    host_discovery_results: Sequence[HostDiscoveryResult] | None = None,
) -> dict[str, Any]:
    """Build a future-ready JSON document for TCP scan results."""
    addresses = _scan_addresses(scan_result)
    ipv4_addresses = tuple(
        address for address in addresses if address.family_name == "ipv4"
    )
    ipv6_addresses = tuple(
        address for address in addresses if address.family_name == "ipv6"
    )
    ipv4_open_ports, ipv6_open_ports = _scan_findings_by_family(scan_result)
    scan_document: dict[str, Any] = {
        "type": "tcp",
        "run_id": getattr(scan_result, 'run_id', ""),
        "status": getattr(scan_result, 'status', "unknown"),
        "started_at": getattr(scan_result, 'started_at', None),
        "finished_at": getattr(scan_result, 'finished_at', None),
        "settings": getattr(scan_result, 'settings', {}),
        "target": {
            "host": scan_result.target_host,
            "resolved_ip": scan_result.resolved_ip,
            "resolved_ips": [address.address for address in addresses],
            "address_family": getattr(scan_result, "address_family", "ipv4"),
            "addresses": {
                "ipv4": [
                    _build_scan_address_document(address)
                    for address in ipv4_addresses
                ],
                "ipv6": [
                    _build_scan_address_document(address)
                    for address in ipv6_addresses
                ],
            },
        },
        "scope": {
            "ports_tested": scan_result.scanned_ports,
            "ports_requested": list(getattr(scan_result, 'requested_ports', ())),
            "connection_attempts_completed": getattr(scan_result, 'completed_attempts', 0),
        },
        "summary": {
            "open_ports": len(scan_result.open_ports),
            "connection_outcomes": getattr(scan_result, 'outcomes', {}),
            "connection_errors": getattr(scan_result, 'errors', {}),
            "ipv4_open_ports": len(ipv4_open_ports),
            "ipv6_open_ports": len(ipv6_open_ports),
        },
        "timing": {
            "duration_seconds": round(scan_result.duration, 6),
            "phases_seconds": getattr(scan_result, 'phase_durations', {}),
        },
    }

    if report_filters:
        filter_document = dict(report_filters)
        http_filter = filter_document.get("http_status_codes")

        if native_open_port_count is not None and isinstance(http_filter, Mapping):
            shown_count = len(scan_result.open_ports)
            filter_document["http_status_codes"] = {
                **http_filter,
                "native_open_ports": native_open_port_count,
                "shown_open_ports": shown_count,
                "hidden_open_ports": max(0, native_open_port_count - shown_count),
            }

        scan_document["report_filters"] = filter_document

    if host_discovery_results:
        scan_document["host_discovery"] = {
            "method": host_discovery_results[0].method,
            "results": [
                {
                    "address": result.address.address,
                    "address_family": result.address.family_name,
                    "reachable": result.is_up,
                    "state": "reachable" if result.is_up else result.state,
                    "scope_id": result.address.scope_id,
                    "ports_attempted": list(result.ports),
                    "excluded": not result.is_up,
                    "response_time_seconds": round(result.response_time, 6),
                    "error": result.error,
                }
                for result in host_discovery_results
            ],
        }

    open_ports = list(scan_result.open_ports)
    document = {
        "schema": {
            "name": "hylianscan_tcp_scan",
            "version": 2,
        },
        "scan": scan_document,
        "results": {
            "open_ports": [
                build_port_document(finding, scan_result.target_host)
                for finding in open_ports
            ],
            "ipv4": [
                build_port_document(finding, scan_result.target_host)
                for finding in ipv4_open_ports
            ],
            "ipv6": [
                build_port_document(finding, scan_result.target_host)
                for finding in ipv6_open_ports
            ],
        },
    }

    if nmap_enrichment is not None:
        document["enrichment"] = {
            "nmap": build_nmap_enrichment_document(nmap_enrichment)
        }

    return document


def write_tcp_json_report(
    scan_result: ScanResult,
    output_path: Path,
    report_filters: Mapping[str, Any] | None = None,
    nmap_enrichment: NmapEnrichmentResult | None = None,
    native_open_port_count: int | None = None,
    host_discovery_results: Sequence[HostDiscoveryResult] | None = None,
) -> None:
    """Write TCP scan results as pretty JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    document = build_tcp_scan_document(
        scan_result,
        report_filters=report_filters,
        nmap_enrichment=nmap_enrichment,
        native_open_port_count=native_open_port_count,
        host_discovery_results=host_discovery_results,
    )
    write_text_atomic(output_path, json.dumps(document, indent=2, sort_keys=True) + "\n")


def write_multi_tcp_json_report(
    runs: Sequence[
        tuple[
            ScanResult,
            NmapEnrichmentResult | None,
            int,
            Sequence[HostDiscoveryResult] | None,
        ]
    ],
    output_path: Path,
    *,
    input_list_path: str,
    unresolved_targets: Sequence[Mapping[str, str]] = (),
    report_filters: Mapping[str, Any] | None = None,
) -> None:
    """Write consolidated multi-target TCP scan results as pretty JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    target_documents = [
        build_tcp_scan_document(
            scan_result,
            report_filters=report_filters,
            nmap_enrichment=nmap_enrichment,
            native_open_port_count=native_count,
            host_discovery_results=discovery_results,
        )
        for scan_result, nmap_enrichment, native_count, discovery_results in runs
    ]
    document = {
        "schema": {
            "name": "hylianscan_tcp_multi_scan",
            "version": 1,
        },
        "batch": {
            "input_list": input_list_path,
            "targets_requested": len(runs) + len(unresolved_targets),
            "targets_scanned": len(runs),
            "targets_unresolved": len(unresolved_targets),
        },
        "targets": target_documents,
        "unresolved_targets": [dict(item) for item in unresolved_targets],
    }
    write_text_atomic(output_path, json.dumps(document, indent=2, sort_keys=True) + "\n")


def normalize_subdomain_results(subdomains: Sequence[str]) -> list[str]:
    """Normalize, deduplicate, and sort subdomain results for export."""
    normalized = {
        subdomain.strip().lower().strip(".")
        for subdomain in subdomains
        if subdomain.strip()
    }
    return sorted(normalized)


def build_subdomain_provider_documents(
    provider_results: Mapping[str, ProviderRunResult | Sequence[str]],
) -> list[dict[str, Any]]:
    """Build provider-specific subdomain result documents."""
    provider_documents: list[dict[str, Any]] = []

    for provider_name in sorted(provider_results):
        provider_result = provider_results[provider_name]
        if not isinstance(provider_result, ProviderRunResult):
            provider_result = ProviderRunResult(
                subdomains=list(provider_result),
                status="completed",
                exit_code=0,
            )
        subdomains = normalize_subdomain_results(provider_result.subdomains)
        provider_document = {
            "name": provider_name,
            "role": "resolution" if provider_name == "dnsx" else "discovery",
            "count": len(subdomains),
            "status": provider_result.status,
            "exit_code": provider_result.exit_code,
            "reason": provider_result.reason,
            "subdomains": subdomains,
        }
        if provider_result.metadata is not None:
            provider_document["metadata"] = provider_result.metadata
        if provider_result.elapsed_seconds is not None:
            provider_document["elapsed_seconds"] = provider_result.elapsed_seconds
        if provider_result.diagnostics:
            provider_document["diagnostics"] = list(provider_result.diagnostics)
        if provider_result.compatibility is not None:
            provider_document["compatibility"] = dict(provider_result.compatibility)
        provider_documents.append(provider_document)

    return provider_documents


def build_subdomain_discovery_document(
    target_domain: str,
    provider_results: Mapping[str, ProviderRunResult | Sequence[str]],
    httpx_result: HttpxResult | None = None,
    final_subdomains: Sequence[str] | None = None,
    wildcard_filtering: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a provider-aware JSON document for passive subdomain discovery."""
    provider_documents = build_subdomain_provider_documents(provider_results)
    subdomain_sources: dict[str, list[str]] = {}
    discovery_documents = [
        provider_document
        for provider_document in provider_documents
        if provider_document["role"] == "discovery"
    ]

    for provider_document in provider_documents:
        provider_name = provider_document["name"]

        for subdomain in provider_document["subdomains"]:
            subdomain_sources.setdefault(subdomain, []).append(provider_name)

    if final_subdomains is None:
        final_subdomains = sorted(
            {
                subdomain
                for provider_document in provider_documents
                for subdomain in provider_document["subdomains"]
            }
        )
    else:
        final_subdomains = normalize_subdomain_results(final_subdomains)

    candidate_sources: dict[str, list[str]] = {}
    for provider_document in discovery_documents:
        for subdomain in provider_document["subdomains"]:
            candidate_sources.setdefault(subdomain, []).append(provider_document["name"])

    results: dict[str, Any] = {
        "subdomains": final_subdomains,
        "sources": subdomain_sources,
        "candidates": {
            "subdomains": sorted(candidate_sources),
            "sources": candidate_sources,
        },
    }
    dnsx_document = next(
        (provider_document for provider_document in provider_documents if provider_document["name"] == "dnsx"),
        None,
    )
    if dnsx_document is not None:
        results["resolution"] = {
            "provider": "dnsx",
            "status": dnsx_document["status"],
            "exit_code": dnsx_document["exit_code"],
            "reason": dnsx_document["reason"],
            "subdomains": dnsx_document["subdomains"],
        }
        if "metadata" in dnsx_document:
            results["resolution"]["metadata"] = dnsx_document["metadata"]
    if wildcard_filtering is not None:
        results["wildcard_filtering"] = dict(wildcard_filtering)

    document = {
        "schema": {
            "name": "hylianscan_passive_subdomain_discovery",
            "version": 1,
        },
        "discovery": {
            "type": "passive_subdomain",
            "target": {
                "domain": target_domain,
            },
            "summary": {
                "providers": len(provider_documents),
                "deduplicated_subdomains": len(final_subdomains),
            },
        },
        "providers": provider_documents,
        "results": results,
    }

    if httpx_result is not None:
        httpx_document: dict[str, Any] = {
            "enabled": True,
            "status": httpx_result.status,
            "targets_requested": list(httpx_result.targets_requested),
            "live_services": len(httpx_result.findings),
        }
        if httpx_result.reason:
            httpx_document["reason"] = httpx_result.reason
        if httpx_result.findings or not httpx_result.reason:
            httpx_document["results"] = list(httpx_result.findings)
        document["enrichment"] = {"httpx": httpx_document}

    return document


def write_subdomain_json_report(
    target_domain: str,
    provider_results: Mapping[str, ProviderRunResult | Sequence[str]],
    output_path: Path,
    httpx_result: HttpxResult | None = None,
    final_subdomains: Sequence[str] | None = None,
    wildcard_filtering: Mapping[str, Any] | None = None,
) -> None:
    """Write passive subdomain discovery results as provider-aware JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    document = build_subdomain_discovery_document(
        target_domain,
        provider_results,
        httpx_result=httpx_result,
        final_subdomains=final_subdomains,
        wildcard_filtering=wildcard_filtering,
    )
    write_text_atomic(output_path, json.dumps(document, sort_keys=True) + "\n")


def build_nmap_address_document(address: NmapAddress) -> dict[str, Any]:
    """Build one JSON-ready Nmap host address document."""
    return {
        "address": address.address,
        "type": address.address_type,
        "vendor": address.vendor,
    }


def build_nmap_port_document(port: NmapPort) -> dict[str, Any]:
    """Build one JSON-ready imported Nmap open TCP port document."""
    service = port.service

    return {
        "port": port.port,
        "protocol": port.protocol,
        "state": port.state,
        "reason": port.reason,
        "service": {
            "name": service.name,
            "product": service.product,
            "version": service.version,
            "extrainfo": service.extrainfo,
            "tunnel": service.tunnel,
            "method": service.method,
            "conf": service.confidence_raw,
            "confidence": service.confidence,
            "cpe": list(service.cpes),
        },
    }


def build_nmap_enrichment_document(
    enrichment: NmapEnrichmentResult,
) -> dict[str, Any]:
    """Build the optional live Nmap enrichment JSON section."""
    document: dict[str, Any] = {
        "enabled": True,
        "status": enrichment.status,
        "target": enrichment.target,
        "ports_requested": list(enrichment.ports_requested),
        "execution": enrichment.execution,
    }

    if enrichment.runs:
        document["runs"] = [
            build_nmap_enrichment_document(run) for run in enrichment.runs
        ]
        return document

    if enrichment.status == "skipped":
        document["reason"] = enrichment.reason or "unknown"
        return document

    if enrichment.import_result is None:
        document["reason"] = enrichment.reason or "Nmap Service Scan did not return import data."
        return document

    host = require_single_up_host(enrichment.import_result)
    document["metadata"] = asdict(enrichment.import_result.metadata)
    document["disagreements"] = [p.port for p in host.tcp_ports if p.state != "open"]
    document["unreported_ports"] = sorted(
        set(enrichment.ports_requested) - {p.port for p in host.tcp_ports}
    )
    document["ports_returned"] = [
        port.port for port in host.tcp_ports or host.open_tcp_ports
    ]
    document["results"] = [
        build_nmap_port_document(port) for port in host.tcp_ports or host.open_tcp_ports
    ]

    return document


def build_nmap_xml_import_document(
    import_result: NmapXmlImport,
    source_path: str,
) -> dict[str, Any]:
    """Build a JSON document for imported Nmap XML evidence."""
    host = require_single_up_host(import_result)
    metadata = import_result.metadata

    return {
        "tool": "hylianscan",
        "mode": "nmap_xml_import",
        "status": "completed" if metadata.finished_exit == "success" else "partial",
        "source": {
            "path": source_path,
            "scanner": metadata.scanner,
            "args": metadata.args,
            "version": metadata.version,
            "xmloutputversion": metadata.xmloutputversion,
            "start": metadata.start,
            "startstr": metadata.startstr,
            "finished_exit": metadata.finished_exit,
            "finished_error": metadata.finished_error,
        },
        "host": {
            "status": host.status,
            "addresses": [
                build_nmap_address_document(address) for address in host.addresses
            ],
            "primary_address": host.primary_address,
        },
        "open_tcp_ports": [
            build_nmap_port_document(port) for port in host.open_tcp_ports
        ],
    }


def write_nmap_xml_import_json_report(
    import_result: NmapXmlImport,
    source_path: str,
    output_path: Path,
) -> None:
    """Write imported Nmap XML evidence as pretty JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    document = build_nmap_xml_import_document(import_result, source_path)
    write_text_atomic(output_path, json.dumps(document, indent=2, sort_keys=True) + "\n")
