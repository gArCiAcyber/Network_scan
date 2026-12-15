"""Output path resolution and report persistence helpers."""

from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from itertools import count
import os
from pathlib import Path
import re
import tempfile

from core.terminal import escape_controls


DEFAULT_TCP_TEXT_ARGUMENT = "hylianscan_results.txt"
DEFAULT_TCP_JSON_ARGUMENT = "hylianscan_tcp_results.json"
TCP_REPORT_FILENAME = "tcp_report.txt"
TCP_JSON_FILENAME = "tcp_results.json"
SUBDOMAIN_REPORT_FILENAME = "subdomains.txt"
SUBDOMAIN_JSON_FILENAME = "subdomains.json"
NMAP_IMPORT_REPORT_FILENAME = "nmap_import_report.txt"
NMAP_IMPORT_JSON_FILENAME = "nmap_import_results.json"
LIVE_URLS_FILENAME = "live_urls.txt"
ANSI_ESCAPE_PATTERN = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def resolve_output_dir() -> Path:
    """Return the runtime output directory for generated reports."""
    return Path.cwd() / "output"


def build_timestamp() -> str:
    """Return the default UTC timestamp used for output workspaces."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def sanitize_target_name(target: str) -> str:
    """Convert a target value into a safe output directory name."""
    normalized = target.strip().lower()
    sanitized = re.sub(r"[^a-z0-9._-]+", "_", normalized)
    sanitized = re.sub(r"_+", "_", sanitized).strip("._-")

    return sanitized[:120] or "target"


def resolve_output_workspace(
    target: str,
    timestamp: str | None = None,
    timestamp_factory: Callable[[], str] = build_timestamp,
    reserve: bool = False,
) -> Path:
    """Reserve a unique workspace directory for every call.

    ``reserve`` is accepted for existing callers. Creation stays exclusive
    whether the flag is omitted or true.
    """
    del reserve
    timestamp_value = timestamp or timestamp_factory()
    target_dir = resolve_output_dir() / sanitize_target_name(target)
    target_dir.mkdir(parents=True, exist_ok=True)
    for suffix in count():
        name = timestamp_value if suffix == 0 else f"{timestamp_value}_{suffix}"
        workspace = target_dir / name
        try:
            workspace.mkdir()
        except FileExistsError:
            continue
        return workspace


def validate_output_destinations(*paths: Path | None) -> None:
    """Reject reports that would replace each other, including existing aliases."""
    selected = [path for path in paths if path is not None]
    for index, path in enumerate(selected):
        for other in selected[:index]:
            if path.resolve() == other.resolve() or (
                path.exists() and other.exists() and path.samefile(other)
            ):
                raise ValueError("TXT and JSON reports require different output destinations.")


def atomic_write_text(path: Path, text: str) -> None:
    """Replace a report only after its complete UTF-8 content is written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


write_text_atomic = atomic_write_text


def is_default_tcp_text_output_request(output_value: str | None) -> bool:
    """Return True when TCP text output was requested without an explicit path."""
    return output_value == ""


def resolve_explicit_text_output_path(
    output_value: str,
    option_name: str = "--output",
) -> Path:
    """Resolve an explicit TXT filename without changing its directory or name."""
    if output_value.endswith(("/", "\\")):
        raise ValueError(f"{option_name} expects a file path, not a directory.")
    output_path = Path(output_value).expanduser()
    if output_path.is_dir():
        raise ValueError(f"{option_name} expects a file path, not a directory.")
    return output_path if output_path.is_absolute() else Path.cwd() / output_path


def is_default_tcp_json_output_request(output_value: str | None) -> bool:
    """Return True when TCP JSON output was requested without an explicit path."""
    return output_value in ("", DEFAULT_TCP_JSON_ARGUMENT)


def resolve_explicit_json_output_path(output_value: str) -> Path:
    """Resolve an explicit JSON output path, keeping bare names inside output/."""
    if output_value.endswith(("/", "\\")) or not output_value.strip():
        raise ValueError("--json-output expects a file path, not a directory.")
    raw_expanded = Path(output_value).expanduser()
    if raw_expanded.is_dir():
        raise ValueError("--json-output expects a file path, not a directory.")
    has_explicit_dir = (
        raw_expanded.is_absolute()
        or "/" in output_value
        or "\\" in output_value
        or raw_expanded.parent != Path(".")
    )
    if raw_expanded.suffix.lower() != ".json":
        raw_expanded = raw_expanded.with_name(f"{raw_expanded.name}.json")
    if has_explicit_dir:
        return raw_expanded if raw_expanded.is_absolute() else Path.cwd() / raw_expanded
    return resolve_output_dir() / raw_expanded.name


def should_create_tcp_output_workspace(
    output_value: str | None,
    json_output_value: str | None,
    export_urls_value: str | None = None,
) -> bool:
    """Return True when TCP output should use a timestamped workspace."""
    return (
        is_default_tcp_text_output_request(output_value)
        or is_default_tcp_json_output_request(json_output_value)
        or export_urls_value == ""
    )


def should_create_passive_output_workspace(
    output_value: str | None,
    json_output_value: str | None,
    export_urls_value: str | None = None,
) -> bool:
    """Return True when passive output should use a timestamped workspace."""
    return (
        output_value is None
        or is_default_tcp_text_output_request(output_value)
        or is_default_tcp_json_output_request(json_output_value)
        or export_urls_value == ""
    )


def resolve_output_path(
    output_value: str | None,
    workspace_dir: Path | None = None,
) -> Path | None:
    """Resolve the optional TCP TXT output file."""
    if output_value is None:
        return None

    if workspace_dir is not None and is_default_tcp_text_output_request(output_value):
        return workspace_dir / TCP_REPORT_FILENAME

    if is_default_tcp_text_output_request(output_value):
        return resolve_output_dir() / DEFAULT_TCP_TEXT_ARGUMENT
    return resolve_explicit_text_output_path(output_value)


def resolve_json_output_path(
    output_value: str | None,
    workspace_dir: Path | None = None,
) -> Path | None:
    """Resolve a TCP JSON output path, honoring explicit directories."""
    if output_value is None:
        return None

    if is_default_tcp_json_output_request(output_value):
        if workspace_dir is not None:
            return workspace_dir / TCP_JSON_FILENAME
        return resolve_output_dir() / DEFAULT_TCP_JSON_ARGUMENT

    return resolve_explicit_json_output_path(output_value)


def resolve_subdomain_json_output_path(
    output_value: str | None,
    workspace_dir: Path | None = None,
) -> Path | None:
    """Resolve a passive subdomain JSON output path, honoring explicit directories."""
    if output_value is None:
        return None

    if is_default_tcp_json_output_request(output_value):
        if workspace_dir is not None:
            return workspace_dir / SUBDOMAIN_JSON_FILENAME
        return resolve_output_dir() / "hylianscan_subdomains.json"

    return resolve_explicit_json_output_path(output_value)


def resolve_subdomain_output_path(
    output_value: str | None,
    workspace_dir: Path | None = None,
) -> Path:
    """Resolve the mandatory passive subdomain TXT output file path."""
    if workspace_dir is not None and (
        output_value is None or is_default_tcp_text_output_request(output_value)
    ):
        return workspace_dir / SUBDOMAIN_REPORT_FILENAME

    if output_value is None:
        return resolve_output_dir() / "hylianscan_subdomains.txt"

    if is_default_tcp_text_output_request(output_value):
        return resolve_output_dir() / SUBDOMAIN_REPORT_FILENAME
    return resolve_explicit_text_output_path(output_value)


def resolve_nmap_import_output_path(output_value: str | None) -> Path | None:
    """Resolve the optional Nmap XML import TXT output path."""
    if output_value is None:
        return None

    if is_default_tcp_text_output_request(output_value):
        return resolve_output_dir() / NMAP_IMPORT_REPORT_FILENAME
    return resolve_explicit_text_output_path(output_value)


def resolve_nmap_import_json_output_path(output_value: str | None) -> Path | None:
    """Resolve the optional Nmap XML import JSON output path."""
    if output_value is None:
        return None

    if is_default_tcp_json_output_request(output_value):
        return resolve_output_dir() / NMAP_IMPORT_JSON_FILENAME

    return resolve_explicit_json_output_path(output_value)


def save_report(report_text: str, output_path: Path | None) -> None:
    """Persist a TCP text report when requested by the operator."""
    if output_path is None:
        return

    plain_report = escape_controls(ANSI_ESCAPE_PATTERN.sub("", report_text), multiline=True)
    atomic_write_text(output_path, plain_report + "\n")


def save_subdomain_results(subdomains: list[str], output_path: Path) -> None:
    """Persist passive subdomain results without flooding the terminal."""
    plain_names = ANSI_ESCAPE_PATTERN.sub("", "\n".join(subdomains))
    atomic_write_text(output_path, escape_controls(plain_names, multiline=True) + "\n")


def resolve_subdomain_candidates_path(output_path: Path) -> Path:
    """Keep discovery evidence beside the final DNS-confirmed report."""
    return output_path.with_name(f"{output_path.stem}_candidates.txt")


def resolve_export_urls_path(
    export_value: str | None,
    workspace_dir: Path | None = None,
) -> Path | None:
    """Resolve the optional pipeline-ready live URLs file path."""
    if export_value is None:
        return None
    if export_value == "":
        return (
            workspace_dir / LIVE_URLS_FILENAME
            if workspace_dir is not None
            else resolve_output_dir() / LIVE_URLS_FILENAME
        )
    return resolve_explicit_text_output_path(export_value, option_name="--export-urls")


def save_live_urls(urls: Iterable[str], output_path: Path | None) -> list[str]:
    """Persist deduplicated, sanitized HTTP/HTTPS URLs one per line."""
    clean_urls = sorted(
        {
            escape_controls(ANSI_ESCAPE_PATTERN.sub("", url.strip()))
            for url in urls
            if isinstance(url, str) and url.strip()
        }
    )
    if output_path is not None:
        payload = ("\n".join(clean_urls) + "\n") if clean_urls else ""
        atomic_write_text(output_path, payload)
    return clean_urls
