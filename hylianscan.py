#!/usr/bin/env python3
"""Main CLI orchestrator for hylianscan."""

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import time
from datetime import datetime, timezone
from uuid import uuid4

from core.banner import show_banner
from core.cli import (
    get_passive_providers,
    is_quiet_mode,
    is_information_command,
    is_nmap_xml_import_command,
    load_target_list,
    parse_arguments,
    parse_match_codes,
    parse_ports_list,
    resolve_host_discovery,
    resolve_http_probing,
    resolve_max_rate,
    resolve_scan_scope_label,
    resolve_scan_stance,
    validate_mode,
)
from core.colors import (
    ALERT_RED,
    BRIGHT_WHITE,
    INFO_BLUE,
    RESET,
)
from core.info_commands import build_information_command_output
from core.nmap_live_display import NmapServiceScanDisplay
from core.output import (
    resolve_export_urls_path,
    resolve_output_workspace,
    validate_output_destinations,
    resolve_json_output_path,
    resolve_nmap_import_json_output_path,
    resolve_nmap_import_output_path,
    resolve_output_path,
    resolve_subdomain_json_output_path,
    resolve_subdomain_output_path,
    resolve_subdomain_candidates_path,
    save_live_urls,
    save_report,
    save_subdomain_results,
    should_create_passive_output_workspace,
    should_create_tcp_output_workspace,
)
from core.panel import (
    build_final_panel,
    build_nmap_panel,
    build_quiet_final_panel,
    build_saved_text_report,
)
from core.passive_display import (
    PassiveDiscoveryDisplay,
    build_passive_subdomain_summary,
    format_relative_output_path,
    show_passive_providers,
)
from core.tcp_live_display import TCPScanDisplay
from core.terminal import (
    clear_dynamic_line,
    clear_screen,
    print_safe,
    print_report,
    escape_controls,
    wrap_report,
)
from modules.json_exporter import (
    write_multi_tcp_json_report,
    write_nmap_xml_import_json_report,
    write_subdomain_json_report,
    write_tcp_json_report,
)
from modules.http_filter import (
    build_http_status_filter_metadata,
    filter_scan_result_by_http_status,
)
from modules.host_discovery import HostDiscoveryResult, discover_hosts
from modules.httpx_runner import (
    HttpxInterrupted,
    HttpxResult,
    build_skipped_httpx_result,
    format_httpx_summary,
    run_httpx,
    write_httpx_jsonl,
)
from modules.nmap_enrichment import (
    NmapEnrichmentResult,
    build_completed_nmap_enrichment,
    build_failed_nmap_enrichment,
    build_multi_nmap_enrichment,
    build_skipped_nmap_enrichment,
)
from modules.nmap_runner import run_nmap_service_version_scan
from modules.nmap_xml import (
    format_nmap_xml_import_summary,
    parse_single_host_nmap_xml_file,
)
from modules.probes.registry import HTTPS_PORTS
from modules.rate_limiter import MaxRatePacer
from modules.recommender import (
    build_recommendations,
    check_tool_availability,
    format_recommendations,
    format_recommendations_markdown,
)
from modules.scan_stance import ScanStance
from modules.subdomain import (
    DEFAULT_PROVIDER_TIMEOUT_SECONDS, ProviderInterrupted, ProviderRunResult,
    filter_wildcard_subdomains, inspect_provider_compatibility,
    resolve_provider_executable, run_amass, run_dnsx, run_subfinder, scoped_subdomain,
)
from modules.target import TargetInfo, TargetResolutionError, is_ip_address, resolve_target
from modules.tcp_scanner import ScanResult, scan_tcp_ports


def format_match_codes(match_codes: list[int]) -> str:
    """Return a readable HTTP status-code filter label."""
    return ", ".join(str(status_code) for status_code in match_codes)


def extract_live_tcp_urls(scan_result: ScanResult) -> list[str]:
    """Extract confirmed HTTP/HTTPS endpoint URLs from open TCP findings."""
    urls: set[str] = set()
    host_value = scan_result.target_host.strip()
    if is_ip_address(host_value) and ":" in host_value and not host_value.startswith("["):
        host_label = f"[{host_value}]"
    else:
        host_label = host_value

    for finding in scan_result.open_ports:
        banner = getattr(finding, "banner", None)
        tls = getattr(finding, "tls", None)
        has_http = isinstance(banner, str) and banner.lstrip().startswith("HTTP/")
        has_tls = isinstance(tls, dict) and tls.get("status") == "collected"
        if not (has_http or (has_tls and finding.port in HTTPS_PORTS)):
            continue
        scheme = "https" if (finding.port in HTTPS_PORTS or has_tls) else "http"
        default_port = 443 if scheme == "https" else 80
        port_suffix = "" if finding.port == default_port else f":{finding.port}"
        urls.add(f"{scheme}://{host_label}{port_suffix}")
    return sorted(urls)


def merge_subdomain_results(
    provider_results: Mapping[str, ProviderRunResult],
) -> list[str]:
    """Merge provider results into one deduplicated and sorted subdomain list."""
    return sorted(
        {
            subdomain.strip().lower().strip(".")
            for result in provider_results.values()
            for subdomain in result.subdomains
            if subdomain.strip()
        }
    )


def show_target_orientation(
    target: TargetInfo,
    stance: ScanStance,
    port_count: int,
    max_rate: float | None = None,
    nmap_enabled: bool = False,
    nmap_timeout: float | None = None,
    match_codes: list[int] | None = None,
    host_discovery: str | None = None,
    http_probing: bool = True,
    service_probing: bool = True,
) -> None:
    """Show the selected TCP scope and controls before scanning."""
    label_width = 14
    addresses = target.address_records
    address_label = "Resolved IPs" if len(addresses) > 1 else "Resolved IP"
    address_values = ", ".join(
        f"{address.address}%{address.scope_id}" if address.scope_id else address.address
        for address in addresses
    )
    workflow = (
        "TCP discovery -> Native service probing"
        if service_probing
        else "TCP discovery"
    )
    lines = [
        "[*] Hylianscan TCP Scan",
        f"{'Target':<{label_width}}: {target.target_host}",
        f"{address_label:<{label_width}}: {address_values}",
        f"{'Port Scope':<{label_width}}: {port_count} "
        f"{'port' if port_count == 1 else 'ports'} per address",
        f"{'Workers':<{label_width}}: {stance.workers}",
        f"{'Socket Timeout':<{label_width}}: {stance.timeout:.2f}s",
        f"{'Workflow':<{label_width}}: {workflow}",
    ]
    if nmap_enabled:
        deadline_note = (
            f"deadline: {nmap_timeout:g}s"
            if nmap_timeout is not None
            else "no deadline; --nmap-timeout SEC"
        )
        lines.append(
            " " * (label_width + 2) + f"-> Nmap service/version detection ({deadline_note})"
        )

    if max_rate is not None:
        lines.append(f"{'Max Rate':<{label_width}}: {max_rate:g} connection starts/s")

    if host_discovery:
        lines.append(f"{'Host Discovery':<{label_width}}: {host_discovery}")

    if not http_probing:
        lines.append(f"{'HTTP Probing':<{label_width}}: Disabled")

    if match_codes is not None:
        lines.append(
            f"{'HTTP Filter':<{label_width}}: Status codes "
            f"{format_match_codes(match_codes)} (report only)"
        )

    print()
    print_report(f"{INFO_BLUE}{wrap_report(escape_controls(chr(10).join(lines), multiline=True))}{RESET}")
    print()


def run_port_scan(
    target: TargetInfo,
    ports_to_scan: list[int],
    timeout: float,
    max_workers: int,
    max_rate: float | None = None,
    quiet: bool = False,
    http_probing: bool = True,
    pacer: MaxRatePacer | None = None,
    probe_timeout: float | None = None,
    service_probing: bool = True,
) -> ScanResult:
    """Run the threaded TCP scanner without embedding TCP logic in the CLI."""
    display = None if quiet else TCPScanDisplay(target, len(ports_to_scan))

    if display is not None:
        display.start_connect_scan()

    scanner_arguments = {
        "target_host": target.target_host,
        "resolved_ip": target.resolved_ip,
        "ports": ports_to_scan,
        "timeout": timeout,
        "max_workers": max_workers,
        "max_rate": max_rate,
        "http_probing": http_probing,
        "progress_callback": None if display is None else display.handle_progress,
        "open_port_callback": None if display is None else display.handle_open_port,
        "service_probe_start_callback": (
            None if display is None else display.start_service_probe
        ),
        "service_probe_complete_callback": (
            None if display is None else display.complete_service_probe
        ),
    }

    if pacer is not None:
        scanner_arguments["pacer"] = pacer
    if probe_timeout is not None:
        scanner_arguments["probe_timeout"] = probe_timeout
    if not service_probing:
        scanner_arguments["service_probing"] = False

    if target.addresses:
        scanner_arguments["addresses"] = target.address_records

    try:
        return scan_tcp_ports(**scanner_arguments)
    finally:
        if display is not None:
            display.stop()


def run_host_discovery(
    target: TargetInfo,
    method: str,
    timeout: float,
    ports: list[int] | None = None,
    pacer: MaxRatePacer | None = None,
) -> tuple[TargetInfo, tuple[HostDiscoveryResult, ...]]:
    """Run host discovery and return the scan target plus its evidence."""
    discovery_options = {}
    if ports is not None:
        # Keep discovery small and entirely within the selected port scope.
        preferred = [port for port in (443, 80, 22) if port in ports]
        discovery_options["tcp_ports"] = tuple((preferred or ports)[:3])
    if pacer is not None:
        discovery_options["pacer"] = pacer
    discovery_results = discover_hosts(
        target.address_records,
        method,
        timeout=timeout,
        **discovery_options,
    )
    reachable_addresses = tuple(
        result.address for result in discovery_results if result.is_up
    )

    if not reachable_addresses:
        return target, discovery_results

    return target.with_addresses(reachable_addresses), discovery_results


def run_passive_subdomain_discovery(
    domain: str,
    providers: list[str],
    output_path: Path,
    json_output_path: Path | None = None,
    provider_paths: Mapping[str, str | None] | None = None,
    address_family: str = "dual-stack",
    dnsx_resolver: str | None = None,
    dnsx_threads: int | None = None,
    dnsx_rate_limit: int | None = None,
    dnsx_timeout: float | None = None,
    dnsx_retry: int | None = None,
    dnsx_auto_wildcard: bool = False,
    wildcard_check: bool = False,
    dnsx_json: bool = False,
    httpx_enabled: bool = False,
    httpx_binary: str | None = None,
    httpx_timeout: float | None = None,
    export_urls_path: Path | None = None,
    quiet: bool = False,
    provider_timeouts: Mapping[str, float | None] | None = None,
    verbose: bool = False,
    debug: bool = False,
) -> str:
    """Run selected passive discovery providers and return a clean summary."""
    if scoped_subdomain(domain, domain) is None:
        raise ValueError("Passive discovery requires a valid DNS domain name.")
    if not quiet:
        show_passive_providers(providers, domain)
    executable_paths = provider_paths or {}
    executables = {}
    for provider in providers:
        executables[provider] = resolve_provider_executable(
            provider_name={"subfinder": "Subfinder", "amass": "Amass", "dnsx": "DNSx"}[provider],
            default_command=provider,
            path_option=f"--{provider}-path",
            explicit_path=executable_paths.get(provider),
        )
    timeouts = dict.fromkeys(providers, DEFAULT_PROVIDER_TIMEOUT_SECONDS)
    timeouts.update({name: value for name, value in (provider_timeouts or {}).items()
                     if value is not None})
    compatibility = {}
    for provider in providers:
        started = time.monotonic()
        compatibility[provider] = inspect_provider_compatibility(
            provider, executables[provider],
            timeout=min(timeouts[provider], 10.0) if timeouts[provider] is not None else 10.0,
        )
        if timeouts[provider] is not None:
            timeouts[provider] -= time.monotonic() - started
            if timeouts[provider] <= 0:
                raise ValueError(f"{provider} process budget exhausted during compatibility checks.")
        if compatibility[provider]["status"] != "tested":
            reason = compatibility[provider].get("reason", "Output compatibility is unverified.")
            print(f"Warning: {provider} {compatibility[provider]['version']} is "
                  f"{compatibility[provider]['status']}; {reason}", file=sys.stderr)
    display = None if quiet else PassiveDiscoveryDisplay()
    provider_results = {
        provider: ProviderRunResult([], "skipped", reason="Provider has not started.")
        for provider in providers
    }
    subdomains: list[str] = []
    wildcard_filtered: list[str] | None = None
    wildcard_metadata: dict[str, object] | None = None
    httpx_result: HttpxResult | None = None
    httpx_output_path: Path | None = None
    discovery_providers = [provider for provider in providers if provider != "dnsx"]
    provider = ""
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        observed = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=f"{output_path.stem}_observed_",
            suffix=".tsv", dir=output_path.parent, delete=False,
        )
    except OSError as error:
        raise ValueError(f"Unable to create observed-name checkpoint: {error}") from error

    def record_candidate(name: str) -> None:
        try:
            observed.write(f"{provider}\t{name}\n")
            observed.flush()
        except OSError as error:
            raise ValueError(f"Unable to checkpoint observed subdomain: {error}") from error
        if display is not None and (verbose or debug):
            display.show_result(name)

    def save_progress() -> list[str]:
        for name, result in provider_results.items():
            provider_results[name] = replace(result, compatibility=compatibility[name])
        candidates = merge_subdomain_results({
            name: provider_results[name] for name in discovery_providers
        })
        candidates = [name for name in candidates if scoped_subdomain(name, domain)]
        if "dnsx" in providers:
            save_subdomain_results(candidates, resolve_subdomain_candidates_path(output_path))
            final = provider_results["dnsx"].subdomains
        elif wildcard_filtered is not None:
            save_subdomain_results(candidates, resolve_subdomain_candidates_path(output_path))
            final = wildcard_filtered
        else:
            final = candidates
        save_subdomain_results(final, output_path)
        if json_output_path is not None:
            write_subdomain_json_report(
                domain, provider_results, json_output_path, final_subdomains=final,
                httpx_result=httpx_result, wildcard_filtering=wildcard_metadata,
            )
        diagnostics = [
            f"{name}: {line}" for name, result in provider_results.items()
            for line in result.diagnostics
        ]
        if diagnostics:
            save_report("\n".join(diagnostics), output_path.with_name(f"{output_path.stem}_providers.log"))
        return final

    def handle_provider_output(output: str) -> None:
        if display is None:
            return
        if " progress: " in output:
            try:
                count = int(output.rsplit("; ", 1)[1].split(" ", 1)[0])
            except (IndexError, ValueError):
                pass
            else:
                display.update_count(count)
        if debug:
            print_safe(f"[i] {output}")

    try:
        for provider in discovery_providers:
            telemetry_callback = handle_provider_output if display is not None else None
            if display is not None:
                display.start_provider(provider, show_stage=verbose or debug)

            if provider == "subfinder":
                provider_results[provider] = run_subfinder(
                    domain,
                    telemetry_callback=telemetry_callback,
                    executable_path=executable_paths.get("subfinder"),
                    timeout=timeouts[provider],
                    candidate_callback=record_candidate,
                    live_results=(verbose or debug) and not quiet,
                )
            elif provider == "amass":
                known_amass_version = compatibility.get("amass", {}).get("version")
                amass_kwargs: dict[str, object] = {
                    "telemetry_callback": telemetry_callback,
                    "executable_path": executable_paths.get("amass"),
                    "timeout": timeouts[provider],
                    "graph_parent": output_path.parent,
                    "candidate_callback": record_candidate,
                }
                if known_amass_version and known_amass_version != "unknown":
                    amass_kwargs["detected_version"] = known_amass_version
                provider_results[provider] = run_amass(
                    domain,
                    **amass_kwargs,
                )

            if display is not None:
                display.finish_provider(
                    provider_results[provider].status,
                    len(provider_results[provider].subdomains),
                )

            subdomains = save_progress()

        if wildcard_check:
            raw_candidates = [
                name for name in merge_subdomain_results(provider_results)
                if scoped_subdomain(name, domain)
            ]
            wildcard_filtered, wildcard_metadata = filter_wildcard_subdomains(
                domain,
                raw_candidates,
                address_family=address_family,
            )
            subdomains = save_progress()

        if "dnsx" in providers:
            provider = "dnsx"
            candidate_subdomains = (
                list(wildcard_filtered)
                if wildcard_filtered is not None
                else [
                    name for name in merge_subdomain_results(provider_results)
                    if scoped_subdomain(name, domain)
                ]
            )
            if display is not None:
                display.start_provider(
                    provider, show_stage=verbose or debug,
                    input_count=len(candidate_subdomains),
                )
            telemetry_callback = handle_provider_output if display is not None else None

            provider_results["dnsx"] = run_dnsx(
                candidate_subdomains,
                telemetry_callback=telemetry_callback,
                executable_path=executable_paths.get("dnsx"),
                timeout=timeouts[provider],
                address_family=address_family,
                resolver=dnsx_resolver,
                threads=dnsx_threads,
                rate_limit=dnsx_rate_limit,
                query_timeout=dnsx_timeout,
                retry=dnsx_retry,
                auto_wildcard=dnsx_auto_wildcard,
                json_output=dnsx_json,
                candidate_callback=record_candidate,
            )

            if display is not None:
                display.finish_provider(
                    provider_results["dnsx"].status,
                    len(provider_results["dnsx"].subdomains),
                )

        # Discovery already saved its final checkpoint; DNSx changes that state.
        if "dnsx" in providers or not discovery_providers:
            subdomains = save_progress()

        raw_discovery_count = sum(
            len(provider_results[provider].subdomains)
            for provider in discovery_providers
        )

        if httpx_enabled:
            provider = "httpx"
            httpx_targets = [domain, *subdomains]
            if display is not None:
                display.start_provider("httpx")

            try:
                httpx_arguments: dict[str, object] = {"scope": domain}
                if httpx_binary:
                    httpx_arguments["httpx_binary"] = httpx_binary
                if httpx_timeout is not None:
                    httpx_arguments["timeout"] = httpx_timeout
                httpx_result = run_httpx(httpx_targets, **httpx_arguments)
            except HttpxInterrupted as error:
                httpx_result = error.result
                if httpx_result.findings:
                    httpx_output_path = output_path.with_name("httpx.jsonl")
                    write_httpx_jsonl(httpx_result, httpx_output_path)
                raise
            except (RuntimeError, ValueError) as error:
                httpx_result = build_skipped_httpx_result(httpx_targets, str(error), scope=domain)

            if httpx_result.status == "completed" or httpx_result.findings:
                httpx_output_path = output_path.with_name("httpx.jsonl")
                write_httpx_jsonl(httpx_result, httpx_output_path)
            if export_urls_path is not None:
                save_live_urls(
                    (
                        str(finding.get("url") or "")
                        for finding in httpx_result.findings
                    ),
                    export_urls_path,
                )

            if display is not None:
                display.finish_provider(
                    httpx_result.status,
                    len(httpx_result.findings),
                )

            save_progress()
    except (KeyboardInterrupt, ValueError) as error:
        if isinstance(error, ProviderInterrupted):
            provider_results[provider] = error.result
        elif provider in provider_results and provider_results[provider].status == "skipped":
            provider_results[provider] = ProviderRunResult(
                [], "interrupted" if isinstance(error, KeyboardInterrupt) else "failed",
                reason=str(error) or "Interrupted by user.",
            )
        if display is not None and provider in provider_results and provider_results[provider].status != "completed":
            display.finish_provider(
                provider_results[provider].status,
                len(provider_results[provider].subdomains),
            )
        elif display is not None and provider == "httpx":
            display.finish_provider(
                "interrupted" if isinstance(error, KeyboardInterrupt) else "failed",
                len(httpx_result.findings) if httpx_result is not None else 0,
            )
        save_progress()
        raise
    finally:
        observed.close()
        if display is not None:
            display.stop()

    provider_failures = [
        f"{provider}: {result.reason or result.status}"
        for provider, result in provider_results.items()
        if result.status in {"failed", "timed_out"}
    ]

    if provider_failures:
        raise ValueError(
            "Passive discovery completed with provider errors: "
            f"{'; '.join(provider_failures)} Partial results were saved."
        )

    if not subdomains and not quiet:
        print_safe(
            f"{ALERT_RED}[-] No passive subdomains were returned by selected providers.{RESET}"
        )

    summary = build_passive_subdomain_summary(
        domain,
        raw_discovery_count,
        len(subdomains),
        output_path,
        quiet,
        candidate_count=len(candidate_subdomains) if "dnsx" in providers else None,
    )

    if httpx_result is not None:
        display_path = (
            format_relative_output_path(httpx_output_path)
            if httpx_output_path is not None
            else None
        )
        summary = "\n\n".join(
            [summary, format_httpx_summary(httpx_result, display_path)]
        )

    return summary


def run_nmap_xml_import(
    xml_path: str,
    output_path: Path | None = None,
    json_output_path: Path | None = None,
) -> str:
    """Import an existing Nmap XML file and return a plain summary."""
    validate_output_destinations(output_path, json_output_path)
    import_result = parse_single_host_nmap_xml_file(xml_path)
    summary = format_nmap_xml_import_summary(import_result, xml_path)
    save_report(summary, output_path)

    if json_output_path is not None:
        write_nmap_xml_import_json_report(import_result, xml_path, json_output_path)

    return summary


def run_live_nmap_enrichment(
    target: TargetInfo,
    scan_result: ScanResult,
    nmap_binary: str | None = None,
    nmap_timeout: float | None = None,
    *,
    quiet: bool = True,
) -> NmapEnrichmentResult:
    """Run optional Nmap service enrichment against native open TCP ports."""
    findings_by_address: dict[str, list[int]] = {}

    for finding in scan_result.open_ports:
        address = finding.address or target.resolved_ip
        if finding.scope_id and "%" not in address:
            address = f"{address}%{finding.scope_id}"
        findings_by_address.setdefault(address, []).append(finding.port)

    if not findings_by_address:
        return build_skipped_nmap_enrichment(
            "no open TCP ports found.",
            target.resolved_ip,
            [],
        )

    runs = []

    for address, open_ports in findings_by_address.items():
        started = time.perf_counter()
        display = None if quiet else NmapServiceScanDisplay(address, open_ports)
        try:
            if display is not None:
                display.start()
            keyword_arguments = {}

            if nmap_binary:
                keyword_arguments["nmap_binary"] = nmap_binary
            if nmap_timeout is not None:
                keyword_arguments["timeout"] = nmap_timeout

            import_result = run_nmap_service_version_scan(
                address,
                open_ports,
                **keyword_arguments,
            )

            runs.append(
                build_completed_nmap_enrichment(
                    import_result,
                    address,
                    open_ports,
                    elapsed_seconds=time.perf_counter() - started,
                    timeout_seconds=nmap_timeout,
                )
            )
        except KeyboardInterrupt:
            interrupted = build_skipped_nmap_enrichment("Interrupted by operator.", address, open_ports)
            runs.append(replace(interrupted, status="interrupted",
                elapsed_seconds=time.perf_counter() - started,
                timeout_seconds=nmap_timeout,
                terminal_text=interrupted.terminal_text.replace("skipped", "interrupted")))
            break
        except (RuntimeError, ValueError, OSError) as error:
            runs.append(build_failed_nmap_enrichment(error, address, open_ports,
                elapsed_seconds=time.perf_counter() - started,
                timeout_seconds=nmap_timeout))
        finally:
            if display is not None:
                display.stop()

    return build_multi_nmap_enrichment(target.target_host, runs)


def _execute_resolved_tcp_target(
    *,
    target: TargetInfo,
    resolution_duration: float,
    args: object,
    ports_to_scan: list[int],
    match_code_expression: str | None,
    match_codes: list[int] | None,
    scan_stance: ScanStance,
    max_rate: float | None,
    http_probing: bool,
    scan_scope: str,
    host_discovery: str | None,
    service_probing: bool,
    quiet: bool,
    verbose: bool,
    shared_pacer: MaxRatePacer | None = None,
    target_started: float | None = None,
) -> tuple[
    ScanResult,
    int,
    NmapEnrichmentResult | None,
    tuple[HostDiscoveryResult, ...] | None,
    str,
    str,
    bool,
]:
    """Run host discovery, native TCP scan, optional Nmap, and report formatting."""
    started_clock = target_started if target_started is not None else time.perf_counter()
    started_utc = datetime.now(timezone.utc).isoformat()
    run_id = uuid4().hex
    host_discovery_results = None
    discovery_started = time.perf_counter()
    effective_pacer = (
        shared_pacer
        if shared_pacer is not None
        else (MaxRatePacer(max_rate) if host_discovery and max_rate is not None else None)
    )

    if host_discovery:
        target, host_discovery_results = run_host_discovery(
            target,
            host_discovery,
            scan_stance.timeout,
            ports=ports_to_scan,
            pacer=effective_pacer,
        )

    discovery_duration = time.perf_counter() - discovery_started
    if not quiet:
        show_target_orientation(
            target,
            scan_stance,
            len(ports_to_scan),
            max_rate=max_rate,
            nmap_enabled=getattr(args, "nmap", False),
            nmap_timeout=getattr(args, "nmap_timeout", None),
            match_codes=match_codes,
            host_discovery=host_discovery,
            http_probing=http_probing,
            service_probing=service_probing,
        )

    if host_discovery_results and not any(r.is_up for r in host_discovery_results):
        native_scan_result = ScanResult(
            target.target_host,
            target.resolved_ip,
            len(ports_to_scan),
            (),
            0.0,
            addresses=target.address_records,
            status="unconfirmed",
            requested_ports=tuple(ports_to_scan),
        )
    else:
        native_scan_result = run_port_scan(
            target=target,
            ports_to_scan=ports_to_scan,
            timeout=scan_stance.timeout,
            max_workers=scan_stance.workers,
            max_rate=max_rate,
            quiet=quiet,
            http_probing=http_probing,
            **({"pacer": effective_pacer} if effective_pacer is not None else {}),
            probe_timeout=getattr(args, "probe_timeout", None),
            **({} if service_probing else {"service_probing": False}),
        )
    if not quiet:
        print_safe(
            f"{BRIGHT_WHITE}"
            + wrap_report(
                f"[*] Native scan: {native_scan_result.status}; "
                f"{len(native_scan_result.open_ports)} open TCP endpoints; "
                f"{native_scan_result.duration:.2f}s elapsed"
            )
            + RESET
        )
    filtered_scan_result = filter_scan_result_by_http_status(
        native_scan_result,
        match_codes,
    )
    http_status_filter = (
        format_match_codes(match_codes) if match_codes is not None else None
    )
    nmap_enrichment = None

    enrichment_started = time.perf_counter()
    if getattr(args, "nmap", False) and native_scan_result.status != "interrupted":
        nmap_enrichment = run_live_nmap_enrichment(
            target,
            native_scan_result,
            getattr(args, "nmap_path", None),
            getattr(args, "nmap_timeout", None),
            quiet=quiet,
        )

    interrupted = native_scan_result.status == "interrupted" or (
        nmap_enrichment is not None
        and (
            nmap_enrichment.status == "interrupted"
            or any(run.status == "interrupted" for run in nmap_enrichment.runs)
        )
    )
    filtered_scan_result = replace(
        filtered_scan_result,
        run_id=run_id,
        started_at=started_utc,
        finished_at=datetime.now(timezone.utc).isoformat(),
        status="interrupted" if interrupted else filtered_scan_result.status,
        settings={
            **filtered_scan_result.settings,
            "resolve_timeout": getattr(args, "resolve_timeout", None),
            "host_discovery": host_discovery,
        },
        phase_durations={
            **filtered_scan_result.phase_durations,
            "resolution": resolution_duration,
            "host_discovery": discovery_duration,
            "enrichment": time.perf_counter() - enrichment_started,
            "total": time.perf_counter() - started_clock,
        },
    )
    if quiet:
        final_panel = build_quiet_final_panel(
            filtered_scan_result,
            scan_scope=scan_scope,
            native_open_port_count=len(native_scan_result.open_ports),
            http_status_filter=http_status_filter,
            show_evidence=verbose,
        )
    else:
        final_panel = build_final_panel(
            filtered_scan_result,
            scan_scope=scan_scope,
            native_open_port_count=len(native_scan_result.open_ports),
            http_status_filter=http_status_filter,
            show_evidence=verbose,
        )

    discovery_report = ""
    if host_discovery_results:
        discovery_report = "\nHost discovery (unconfirmed addresses excluded):\n" + "\n".join(
            f"{r.address.address}{'%' + str(r.address.scope_id) if r.address.scope_id else ''}: "
            f"{'reachable' if r.is_up else r.state}; ports={r.ports}; {r.error or ''}"
            for r in host_discovery_results
        )
    discovery_report = escape_controls(discovery_report, multiline=True)
    terminal_report = final_panel + discovery_report

    nmap_panel = (
        build_nmap_panel(nmap_enrichment.terminal_text, quiet=quiet)
        if nmap_enrichment is not None
        else None
    )
    if nmap_panel is not None:
        terminal_report = "\n\n".join([terminal_report, nmap_panel])

    saved_report = build_saved_text_report(
        filtered_scan_result,
        scan_scope=scan_scope,
        base_report=final_panel + discovery_report,
        match_code_expression=match_code_expression,
        nmap_text=nmap_panel,
        show_evidence=verbose,
    )
    return (
        filtered_scan_result,
        len(native_scan_result.open_ports),
        nmap_enrichment,
        host_discovery_results,
        terminal_report,
        saved_report,
        interrupted,
    )


def main() -> None:
    """Coordinate the full CLI execution flow."""
    quiet = False
    run_started = time.perf_counter()

    try:
        args = parse_arguments()
        quiet = is_quiet_mode(args)

        if is_information_command(args):
            print(build_information_command_output(args))
            return

        validate_mode(args)

        if is_nmap_xml_import_command(args):
            output_path = resolve_nmap_import_output_path(args.output)
            json_output_path = resolve_nmap_import_json_output_path(args.json_output)
            print(
                run_nmap_xml_import(
                    args.nmap_xml,
                    output_path=output_path,
                    json_output_path=json_output_path,
                )
            )
            return

        if not quiet:
            clear_screen()
            show_banner()

        passive_providers = get_passive_providers(args)
        export_urls_arg = getattr(args, "export_urls", None)

        if passive_providers:
            if scoped_subdomain(args.target, args.target) is None:
                raise ValueError("Passive discovery requires a valid DNS domain name.")
            if args.output is not None and not should_create_passive_output_workspace(args.output, None):
                resolve_subdomain_output_path(args.output)
            if args.json_output is not None and not should_create_passive_output_workspace("", args.json_output):
                resolve_subdomain_json_output_path(args.json_output)
            if export_urls_arg not in (None, ""):
                resolve_export_urls_path(export_urls_arg)
            for provider in passive_providers:
                resolve_provider_executable(
                    provider_name={"subfinder": "Subfinder", "amass": "Amass", "dnsx": "DNSx"}[provider],
                    default_command=provider,
                    path_option=f"--{provider}-path",
                    explicit_path=getattr(args, f"{provider}_path", None),
                )
            workspace_dir = (
                resolve_output_workspace(args.target, reserve=True)
                if should_create_passive_output_workspace(
                    args.output, args.json_output, export_urls_arg
                )
                else None
            )
            output_path = resolve_subdomain_output_path(
                args.output,
                workspace_dir=workspace_dir,
            )
            json_output_path = resolve_subdomain_json_output_path(
                args.json_output,
                workspace_dir=workspace_dir,
            )
            export_urls_path = resolve_export_urls_path(
                export_urls_arg,
                workspace_dir=workspace_dir,
            )
            validate_output_destinations(output_path, json_output_path, export_urls_path)

            final_panel = run_passive_subdomain_discovery(
                domain=args.target,
                providers=passive_providers,
                output_path=output_path,
                json_output_path=json_output_path,
                provider_paths={
                    "subfinder": getattr(args, "subfinder_path", None),
                    "amass": getattr(args, "amass_path", None),
                    "dnsx": getattr(args, "dnsx_path", None),
                },
                provider_timeouts={
                    "subfinder": getattr(args, "subfinder_timeout", None),
                    "amass": getattr(args, "amass_timeout", None),
                    "dnsx": getattr(args, "dnsx_process_timeout", None),
                },
                address_family=getattr(args, "address_family", "dual-stack"),
                dnsx_resolver=getattr(args, "dnsx_resolver", None),
                dnsx_threads=getattr(args, "dnsx_threads", None),
                dnsx_rate_limit=getattr(args, "dnsx_rate_limit", None),
                dnsx_timeout=getattr(args, "dnsx_timeout", None),
                dnsx_retry=getattr(args, "dnsx_retry", None),
                dnsx_auto_wildcard=getattr(args, "dnsx_auto_wildcard", False),
                wildcard_check=getattr(args, "wildcard_check", False),
                dnsx_json=getattr(args, "dnsx_json", False),
                httpx_enabled=getattr(args, "httpx", False),
                httpx_binary=getattr(args, "httpx_path", None),
                httpx_timeout=getattr(args, "httpx_timeout", None),
                export_urls_path=export_urls_path,
                quiet=quiet,
                verbose=getattr(args, "verbose", False),
                debug=getattr(args, "debug", False),
            )
            print(final_panel)
        elif getattr(args, "input_list", None):
            target_entries = load_target_list(args.input_list)
            ports_to_scan = parse_ports_list(args)
            match_code_expression = getattr(args, "match_code", None)
            match_codes = parse_match_codes(match_code_expression)
            report_filters = build_http_status_filter_metadata(
                match_code_expression,
                match_codes,
            )
            scan_stance = resolve_scan_stance(args)
            max_rate = resolve_max_rate(args)
            http_probing = resolve_http_probing(args)
            scan_scope = resolve_scan_scope_label(args)
            host_discovery = resolve_host_discovery(args)
            verbose = getattr(args, "verbose", False)
            if args.output is not None and not should_create_tcp_output_workspace(args.output, None):
                resolve_output_path(args.output)
            if args.json_output is not None and not should_create_tcp_output_workspace(None, args.json_output):
                resolve_json_output_path(args.json_output)
            if export_urls_arg not in (None, ""):
                resolve_export_urls_path(export_urls_arg)

            batch_label = Path(args.input_list).stem or "input_list"
            workspace_dir = (
                resolve_output_workspace(batch_label, reserve=True)
                if should_create_tcp_output_workspace(
                    args.output, args.json_output, export_urls_arg
                )
                else None
            )
            output_path = resolve_output_path(args.output, workspace_dir=workspace_dir)
            json_output_path = resolve_json_output_path(
                args.json_output,
                workspace_dir=workspace_dir,
            )
            export_urls_path = resolve_export_urls_path(
                export_urls_arg,
                workspace_dir=workspace_dir,
            )
            validate_output_destinations(output_path, json_output_path, export_urls_path)

            service_probing = bool(
                json_output_path is not None
                or match_codes is not None
                or verbose
                or getattr(args, "http_probing", None) is True
                or export_urls_path is not None
                or getattr(args, "recommender", False)
            )
            batch_pacer = MaxRatePacer(max_rate) if max_rate is not None else None
            runs = []
            unresolved_targets: list[dict[str, str]] = []
            terminal_sections: list[str] = []
            saved_sections: list[str] = []
            collected_urls: list[str] = []
            batch_interrupted = False

            for raw_target in target_entries:
                target_started = time.perf_counter()
                try:
                    resolution_started = time.perf_counter()
                    target = resolve_target(
                        raw_target,
                        address_family=getattr(args, "address_family", "dual-stack"),
                        **({"timeout": args.resolve_timeout} if getattr(args, "resolve_timeout", None) is not None else {}),
                    )
                    resolution_duration = time.perf_counter() - resolution_started
                except TargetResolutionError as error:
                    unresolved_targets.append({"target": raw_target, "error": str(error)})
                    notice = f"[-] Skipping {escape_controls(raw_target)}: {escape_controls(str(error))}"
                    saved_sections.append(notice)
                    if not quiet:
                        print_safe(f"{ALERT_RED}{notice}{RESET}")
                    continue

                (
                    filtered_result,
                    native_count,
                    nmap_enrichment,
                    discovery_results,
                    terminal_report,
                    saved_report,
                    interrupted,
                ) = _execute_resolved_tcp_target(
                    target=target,
                    resolution_duration=resolution_duration,
                    args=args,
                    ports_to_scan=ports_to_scan,
                    match_code_expression=match_code_expression,
                    match_codes=match_codes,
                    scan_stance=scan_stance,
                    max_rate=max_rate,
                    http_probing=http_probing,
                    scan_scope=scan_scope,
                    host_discovery=host_discovery,
                    service_probing=service_probing,
                    quiet=quiet,
                    verbose=verbose,
                    shared_pacer=batch_pacer,
                    target_started=target_started,
                )
                runs.append((filtered_result, nmap_enrichment, native_count, discovery_results))
                terminal_sections.append(terminal_report)
                saved_sections.append(saved_report)
                collected_urls.extend(extract_live_tcp_urls(filtered_result))
                print_report(terminal_report)

                if getattr(args, "recommender", False) and filtered_result.open_ports:
                    rec_report = build_recommendations(filtered_result)
                    rec_report = check_tool_availability(rec_report)
                    if rec_report.suggestions:
                        print()
                        print_report(format_recommendations(rec_report) if quiet else
                                     f"{INFO_BLUE}{format_recommendations(rec_report)}{RESET}")

                if interrupted:
                    batch_interrupted = True
                    break

            save_report("\n\n".join(saved_sections), output_path)
            if json_output_path is not None:
                write_multi_tcp_json_report(
                    runs,
                    json_output_path,
                    input_list_path=args.input_list,
                    unresolved_targets=unresolved_targets,
                    report_filters=report_filters,
                )
            save_live_urls(collected_urls, export_urls_path)

            if batch_interrupted:
                raise SystemExit(130)
            if not runs:
                raise SystemExit(1)
            if output_path is not None and not quiet:
                print_safe(f"[*] Report saved to: {output_path}")
        else:
            ports_to_scan = parse_ports_list(args)
            match_code_expression = getattr(args, "match_code", None)
            match_codes = parse_match_codes(match_code_expression)
            report_filters = build_http_status_filter_metadata(
                match_code_expression,
                match_codes,
            )
            scan_stance = resolve_scan_stance(args)
            max_rate = resolve_max_rate(args)
            http_probing = resolve_http_probing(args)
            scan_scope = resolve_scan_scope_label(args)
            if args.output is not None and not should_create_tcp_output_workspace(args.output, None):
                resolve_output_path(args.output)
            if args.json_output is not None and not should_create_tcp_output_workspace(None, args.json_output):
                resolve_json_output_path(args.json_output)
            if export_urls_arg not in (None, ""):
                resolve_export_urls_path(export_urls_arg)
            resolution_started = time.perf_counter()
            target = resolve_target(
                args.target,
                address_family=getattr(args, "address_family", "dual-stack"),
                **({"timeout": args.resolve_timeout} if getattr(args, "resolve_timeout", None) is not None else {}),
            )
            resolution_duration = time.perf_counter() - resolution_started
            workspace_dir = (
                resolve_output_workspace(args.target, reserve=True)
                if should_create_tcp_output_workspace(
                    args.output,
                    args.json_output,
                    export_urls_arg,
                )
                else None
            )
            output_path = resolve_output_path(args.output, workspace_dir=workspace_dir)
            json_output_path = resolve_json_output_path(
                args.json_output,
                workspace_dir=workspace_dir,
            )
            export_urls_path = resolve_export_urls_path(
                export_urls_arg,
                workspace_dir=workspace_dir,
            )
            validate_output_destinations(output_path, json_output_path, export_urls_path)
            host_discovery = resolve_host_discovery(args)
            verbose = getattr(args, "verbose", False)
            service_probing = bool(
                json_output_path is not None
                or match_codes is not None
                or verbose
                or getattr(args, "http_probing", None) is True
                or export_urls_path is not None
                or getattr(args, "recommender", False)
            )

            (
                filtered_scan_result,
                native_open_count,
                nmap_enrichment,
                host_discovery_results,
                terminal_report,
                saved_report,
                interrupted,
            ) = _execute_resolved_tcp_target(
                target=target,
                resolution_duration=resolution_duration,
                args=args,
                ports_to_scan=ports_to_scan,
                match_code_expression=match_code_expression,
                match_codes=match_codes,
                scan_stance=scan_stance,
                max_rate=max_rate,
                http_probing=http_probing,
                scan_scope=scan_scope,
                host_discovery=host_discovery,
                service_probing=service_probing,
                quiet=quiet,
                verbose=verbose,
                target_started=run_started,
            )

            save_report(saved_report, output_path)

            if json_output_path is not None:
                write_tcp_json_report(
                    filtered_scan_result,
                    json_output_path,
                    report_filters=report_filters,
                    nmap_enrichment=nmap_enrichment,
                    native_open_port_count=native_open_count,
                    host_discovery_results=host_discovery_results,
                )

            save_live_urls(extract_live_tcp_urls(filtered_scan_result), export_urls_path)

            print_report(terminal_report)

            if getattr(args, "recommender", False) and filtered_scan_result.open_ports:
                rec_report = build_recommendations(filtered_scan_result)
                rec_report = check_tool_availability(rec_report)
                if rec_report.suggestions:
                    print()
                    print_report(format_recommendations(rec_report) if quiet else
                                 f"{INFO_BLUE}{format_recommendations(rec_report)}{RESET}")
                    if workspace_dir is not None:
                        md_path = workspace_dir / "next_steps.md"
                        from core.output import atomic_write_text
                        atomic_write_text(md_path, format_recommendations_markdown(rec_report) + "\n")
                        if not quiet:
                            print_safe(f"[*] Recommendations saved to: {md_path}")

            if interrupted:
                raise SystemExit(130)
            if filtered_scan_result.status == "unconfirmed":
                raise SystemExit(1)

            if output_path is not None and not quiet:
                print_safe(f"[*] Report saved to: {output_path}")

    except ValueError as error:
        if quiet:
            print(f"Error: {error}")
        else:
            print(f"\n{ALERT_RED}[-] {error}{RESET}")
        raise SystemExit(1) from error

    except KeyboardInterrupt:
        if quiet:
            print("Scan aborted. Exiting safely.")
        else:
            clear_dynamic_line()
            print(f"\n{INFO_BLUE}[-] Scan aborted by {ALERT_RED}Ganondorf{INFO_BLUE}. Exiting safely.{RESET}")
        raise SystemExit(130)


if __name__ == "__main__":
    main()
