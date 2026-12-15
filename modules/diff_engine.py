"""Attack-surface comparison engine (--diff) for Hylianscan JSON reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.terminal import escape_controls, wrap_report


def _load_json_report(path_value: str) -> dict[str, Any]:
    path = Path(path_value).expanduser()
    if not path.is_file():
        raise ValueError(f"Diff input file does not exist: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Invalid JSON report {path}: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("schema"), dict):
        raise ValueError(f"Unrecognized Hylianscan JSON schema in {path}.")
    return data


def _extract_tcp_endpoints(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    endpoints: dict[str, dict[str, Any]] = {}
    targets = doc.get("targets") if doc["schema"].get("name") == "hylianscan_tcp_multi_scan" else [doc]
    for target_doc in targets or []:
        if not isinstance(target_doc, dict):
            continue
        fallback_ip = ((target_doc.get("scan") or {}).get("target") or {}).get("resolved_ip") or "?"
        for port_doc in (target_doc.get("results") or {}).get("open_ports") or []:
            if not isinstance(port_doc, dict):
                continue
            addr = port_doc.get("address") or fallback_ip
            scope = port_doc.get("scope_id") or 0
            if scope and "%" not in str(addr):
                addr = f"{addr}%{scope}"
            bracketed = f"[{addr}]" if ":" in str(addr) else str(addr)
            key = f"{bracketed}:{port_doc.get('port')}"
            cert_fp = ((((port_doc.get("tls") or {}).get("certificate") or {}).get("fingerprints") or {}).get("sha256"))
            banner = ((port_doc.get("banner") or {}).get("raw") or "")
            first_line = banner.splitlines()[0].strip()[:100] if isinstance(banner, str) and banner.strip() else None
            endpoints[key] = {
                "service": ((port_doc.get("service") or {}).get("name")),
                "banner_head": first_line,
                "tls_sha256": cert_fp,
            }
    return endpoints


def build_report_diff(baseline_path: str, current_path: str) -> dict[str, Any]:
    """Compare two TCP or two Passive Hylianscan JSON reports."""
    base = _load_json_report(baseline_path)
    curr = _load_json_report(current_path)
    base_schema = base["schema"].get("name")
    curr_schema = curr["schema"].get("name")

    tcp_schemas = {"hylianscan_tcp_scan", "hylianscan_tcp_multi_scan"}
    if base_schema in tcp_schemas and curr_schema in tcp_schemas:
        old_ep = _extract_tcp_endpoints(base)
        new_ep = _extract_tcp_endpoints(curr)
        added = sorted(set(new_ep) - set(old_ep))
        removed = sorted(set(old_ep) - set(new_ep))
        changed: list[dict[str, Any]] = []
        for key in sorted(set(old_ep) & set(new_ep)):
            diffs: dict[str, Any] = {}
            if old_ep[key]["banner_head"] != new_ep[key]["banner_head"]:
                diffs["banner"] = {"before": old_ep[key]["banner_head"], "after": new_ep[key]["banner_head"]}
            if old_ep[key]["tls_sha256"] != new_ep[key]["tls_sha256"]:
                diffs["tls_sha256"] = {"before": old_ep[key]["tls_sha256"], "after": new_ep[key]["tls_sha256"]}
            if diffs:
                changed.append({"endpoint": key, "changes": diffs})
        return {
            "schema": {"name": "hylianscan_diff", "version": 1},
            "mode": "tcp",
            "baseline": baseline_path,
            "current": current_path,
            "added_endpoints": added,
            "removed_endpoints": removed,
            "changed_endpoints": changed,
        }

    if base_schema == "hylianscan_passive_subdomain_discovery" and curr_schema == base_schema:
        old_subs = set(((base.get("results") or {}).get("subdomains")) or [])
        new_subs = set(((curr.get("results") or {}).get("subdomains")) or [])
        old_urls = {
            str(item.get("url"))
            for item in (((base.get("enrichment") or {}).get("httpx") or {}).get("results") or [])
            if isinstance(item, dict) and item.get("url")
        }
        new_urls = {
            str(item.get("url"))
            for item in (((curr.get("enrichment") or {}).get("httpx") or {}).get("results") or [])
            if isinstance(item, dict) and item.get("url")
        }
        return {
            "schema": {"name": "hylianscan_diff", "version": 1},
            "mode": "passive_subdomain",
            "baseline": baseline_path,
            "current": current_path,
            "added_subdomains": sorted(new_subs - old_subs),
            "removed_subdomains": sorted(old_subs - new_subs),
            "added_urls": sorted(new_urls - old_urls),
            "removed_urls": sorted(old_urls - new_urls),
        }

    raise ValueError(
        f"Cannot diff incompatible report schemas: {base_schema!r} vs {curr_schema!r}."
    )


def format_diff_summary(diff_doc: dict[str, Any]) -> str:
    """Format a human-readable attack-surface diff report."""
    lines = [
        "[+] HYLIANSIGHT ATTACK SURFACE DIFF",
        f"Mode      : {diff_doc['mode']}",
        f"Baseline  : {diff_doc['baseline']}",
        f"Current   : {diff_doc['current']}",
        "",
    ]
    if diff_doc["mode"] == "tcp":
        added = diff_doc["added_endpoints"]
        removed = diff_doc["removed_endpoints"]
        changed = diff_doc["changed_endpoints"]
        lines.append(
            f"Summary   : +{len(added)} newly open, -{len(removed)} absent, ~{len(changed)} changed"
        )
        for ep in added:
            lines.append(f"  [+] Open {ep}")
        for ep in removed:
            lines.append(f"  [-] Absent {ep}")
        for item in changed:
            ep = item["endpoint"]
            for field_name, delta in item["changes"].items():
                lines.append(f"  [~] {ep} {field_name}: {delta['before']!r} -> {delta['after']!r}")
    else:
        added_s = diff_doc["added_subdomains"]
        removed_s = diff_doc["removed_subdomains"]
        added_u = diff_doc["added_urls"]
        lines.append(
            f"Summary   : +{len(added_s)} new subdomains, -{len(removed_s)} removed, +{len(added_u)} new HTTPx URLs"
        )
        for sub in added_s:
            lines.append(f"  [+] {sub}")
        for sub in removed_s:
            lines.append(f"  [-] {sub}")
        for url in added_u:
            lines.append(f"  [+] URL {url}")
    return wrap_report(escape_controls("\n".join(lines), multiline=True))
