"""Optional ProjectDiscovery Katana web-crawling integration."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any
from urllib.parse import urlparse

from core.output import write_text_atomic
from core.terminal import escape_controls, wrap_report
from modules.subdomain import resolve_provider_executable, scoped_subdomain, stop_provider


DEFAULT_KATANA_BINARY = "katana"
DEFAULT_KATANA_TIMEOUT = 180.0
MAX_KATANA_SUMMARY = 15


@dataclass(frozen=True)
class KatanaResult:
    """Structured outcome from an optional Katana web crawl."""

    status: str
    urls_requested: tuple[str, ...]
    endpoints: tuple[str, ...] = ()
    records: tuple[dict[str, Any], ...] = ()
    reason: str | None = None


class KatanaInterrupted(KeyboardInterrupt):
    """Carry partial Katana findings through operator cancellation."""

    def __init__(self, result: KatanaResult) -> None:
        super().__init__("Katana interrupted")
        self.result = result


def _is_projectdiscovery_katana(executable: str) -> bool:
    try:
        completed = subprocess.run(
            [executable, "-h"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    help_text = f"{completed.stdout or ''}\n{completed.stderr or ''}"
    return ("-jsonl" in help_text or "-j" in help_text) and "-jc" in help_text


def resolve_katana_executable(explicit_path: str | None = None) -> str:
    """Resolve ProjectDiscovery Katana from PATH or --katana-path."""
    if explicit_path:
        resolved = resolve_provider_executable(
            provider_name="Katana",
            default_command=DEFAULT_KATANA_BINARY,
            path_option="--katana-path",
            explicit_path=explicit_path,
        )
        if not _is_projectdiscovery_katana(resolved):
            raise ValueError(
                f"Katana binary at {resolved} is missing required ProjectDiscovery flags (-jsonl/-jc)."
            )
        return resolved

    found = shutil.which(DEFAULT_KATANA_BINARY)
    if found is None:
        raise ValueError(
            "Katana binary not found in PATH. Install ProjectDiscovery Katana or pass --katana-path."
        )
    if not _is_projectdiscovery_katana(found):
        raise ValueError(
            f"Found '{found}', but it is not ProjectDiscovery Katana (missing -jsonl/-jc)."
        )
    return found


def normalize_katana_urls(urls: Sequence[str], *, scope: str | None = None) -> list[str]:
    """Validate HTTP/HTTPS seed URLs and optionally enforce domain membership."""
    if isinstance(urls, (str, bytes)):
        raise ValueError("Katana requires a sequence of seed URLs.")
    root = scope.strip().lower().removesuffix(".") if scope else None
    normalized: set[str] = set()
    for raw in urls:
        if not isinstance(raw, str) or any(ord(c) < 33 or ord(c) == 127 for c in raw):
            raise ValueError(f"Invalid Katana seed URL: {raw!r}")
        parsed = urlparse(raw.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Invalid Katana seed URL: {raw!r}")
        if root is not None and scoped_subdomain(parsed.hostname, root) != parsed.hostname.lower():
            raise ValueError(f"Out-of-scope Katana seed URL: {raw!r}")
        normalized.add(raw.strip())
    if not normalized:
        raise ValueError("Katana requires at least one live HTTP/HTTPS URL.")
    return sorted(normalized)


def build_katana_command(katana_binary: str = DEFAULT_KATANA_BINARY) -> list[str]:
    clean = katana_binary.strip()
    if not clean:
        raise ValueError("Katana requires a binary name or path.")
    return [clean, "-silent", "-nc", "-jsonl", "-jc", "-d", "2"]


def parse_katana_jsonl(
    output: str,
    *,
    allow_partial_last_line: bool = False,
) -> tuple[tuple[str, ...], tuple[dict[str, Any], ...]]:
    """Extract deduplicated endpoint URLs and structured JSONL records from Katana."""
    records: list[dict[str, Any]] = []
    endpoints: set[str] = set()
    lines = [(idx, line) for idx, line in enumerate(output.splitlines(), start=1) if line.strip()]
    for index, (line_no, line) in enumerate(lines):
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            if allow_partial_last_line and index == len(lines) - 1:
                break
            raise RuntimeError(f"Katana returned malformed JSONL on line {line_no}.") from error
        if not isinstance(item, dict):
            continue
        records.append(item)
        req = item.get("request")
        endpoint = req.get("endpoint") if isinstance(req, dict) else item.get("endpoint")
        if isinstance(endpoint, str) and endpoint.strip():
            endpoints.add(endpoint.strip())
    return tuple(sorted(endpoints)), tuple(records)


def run_katana(
    urls: Sequence[str],
    *,
    scope: str | None = None,
    katana_binary: str = DEFAULT_KATANA_BINARY,
    timeout: float | None = DEFAULT_KATANA_TIMEOUT,
) -> KatanaResult:
    """Run Katana in an isolated temp CWD and retain partial JSONL on timeout/Ctrl+C."""
    seed_urls = normalize_katana_urls(urls, scope=scope)
    if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("Katana timeout must be a finite positive number.")
    resolved = resolve_katana_executable(None if katana_binary == DEFAULT_KATANA_BINARY else katana_binary)
    command = build_katana_command(resolved)
    status = "completed"
    reason: str | None = None
    interrupted = False

    with ExitStack() as stack:
        run_cwd = stack.enter_context(tempfile.TemporaryDirectory())
        stdin_file = stack.enter_context(tempfile.TemporaryFile())
        stdin_file.write(("\n".join(seed_urls) + "\n").encode("utf-8"))
        stdin_file.seek(0)
        stdout_file = stack.enter_context(tempfile.TemporaryFile())
        stderr_file = stack.enter_context(tempfile.TemporaryFile())
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                command,
                stdin=stdin_file,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=run_cwd,
                shell=False,
                start_new_session=os.name == "posix",
            )
        except OSError as error:
            raise RuntimeError(f"Unable to start Katana: {error}") from error

        return_code: int | None = None
        try:
            while True:
                return_code = process.poll()
                if return_code is not None:
                    break
                elapsed = time.monotonic() - started
                if timeout is not None and elapsed >= timeout:
                    status = "timed_out"
                    reason = f"Katana timed out after {timeout:.1f} seconds."
                    break
                time.sleep(min(0.05, max(0.0, timeout - elapsed)) if timeout is not None else 0.05)
        except KeyboardInterrupt:
            status = "interrupted"
            reason = "Interrupted by user."
            interrupted = True
        finally:
            if process.poll() is None or os.name == "posix":
                stop_provider(process)

        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout_text = stdout_file.read().decode("utf-8", errors="replace")
        stderr_text = stderr_file.read().decode("utf-8", errors="replace")

    endpoints, records = parse_katana_jsonl(
        stdout_text, allow_partial_last_line=status in {"timed_out", "interrupted"}
    )
    if interrupted:
        raise KatanaInterrupted(
            KatanaResult("interrupted", tuple(seed_urls), endpoints, records, reason)
        )
    if status == "timed_out":
        return KatanaResult("timed_out", tuple(seed_urls), endpoints, records, reason)
    if return_code != 0:
        detail = " ".join(stderr_text.split())[:400] or "no stderr output"
        msg = f"Katana failed with exit code {return_code}: {detail}"
        if records:
            return KatanaResult("failed", tuple(seed_urls), endpoints, records, msg)
        raise RuntimeError(msg)
    return KatanaResult("completed", tuple(seed_urls), endpoints, records)


def write_katana_jsonl(result: KatanaResult, output_path: Path) -> None:
    if result.status != "completed" and not result.records:
        return
    write_text_atomic(
        output_path,
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in result.records),
    )


def format_katana_summary(result: KatanaResult, output_path: str | None = None) -> str:
    lines = [
        "[+] KATANA WEB CRAWL",
        f"Status             : {result.status}",
        f"Seed URLs          : {len(result.urls_requested)}",
        f"Endpoints observed : {len(result.endpoints)}",
    ]
    if result.reason:
        lines.append(f"Reason             : {result.reason}")
    if result.endpoints:
        lines.append("")
        for ep in result.endpoints[:MAX_KATANA_SUMMARY]:
            lines.append(f"  {ep}")
        if len(result.endpoints) > MAX_KATANA_SUMMARY:
            lines.append(f"  ... {len(result.endpoints) - MAX_KATANA_SUMMARY} more in JSONL output")
    if output_path:
        lines.append(f"JSONL output       : {output_path}")
    return wrap_report(escape_controls("\n".join(lines), multiline=True))
