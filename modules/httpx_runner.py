"""Optional ProjectDiscovery HTTPx web-probing integration."""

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
from core.terminal import escape_controls, wrap_report

from core.output import write_text_atomic
from modules.subdomain import resolve_provider_executable, scoped_subdomain, stop_provider

DEFAULT_HTTPX_BINARY = "httpx"
# ponytail: one batch timeout; add chunking/resume when large scopes require it.
DEFAULT_HTTPX_TIMEOUT = 300.0
MAX_SUMMARY_FINDINGS = 20
STDERR_PREVIEW_LIMIT = 500


@dataclass(frozen=True)
class HttpxResult:
    """Structured outcome from an optional HTTPx web probe."""

    status: str
    targets_requested: tuple[str, ...]
    findings: tuple[dict[str, Any], ...] = ()
    reason: str | None = None


class HttpxInterrupted(KeyboardInterrupt):
    """Carry partial HTTPx findings through operator cancellation."""

    def __init__(self, result: HttpxResult) -> None:
        super().__init__("HTTPx interrupted")
        self.result = result


def _is_projectdiscovery_httpx(executable: str) -> bool:
    """Verify the candidate binary exposes ProjectDiscovery HTTPx CLI flags."""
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
    return "-tech-detect" in help_text and "-status-code" in help_text


def resolve_httpx_executable(explicit_path: str | None = None) -> str:
    """Resolve ProjectDiscovery HTTPx, avoiding Kali's python3-httpx CLI collision."""
    if explicit_path:
        resolved = resolve_provider_executable(
            provider_name="HTTPx",
            default_command=DEFAULT_HTTPX_BINARY,
            path_option="--httpx-path",
            explicit_path=explicit_path,
        )
        if not _is_projectdiscovery_httpx(resolved):
            raise ValueError(
                f"HTTPx binary at {resolved} is not ProjectDiscovery HTTPx "
                "(missing -tech-detect/-status-code; possibly python3-httpx). "
                "Install ProjectDiscovery HTTPx (e.g. 'httpx-toolkit' on Kali Linux) "
                "or provide a valid path with --httpx-path."
            )
        return resolved

    found_candidates = [
        resolved
        for candidate in ("httpx", "httpx-toolkit")
        if (resolved := shutil.which(candidate)) is not None
    ]
    if not found_candidates:
        raise ValueError(
            "HTTPx binary not found in PATH (checked httpx, httpx-toolkit). "
            "Install ProjectDiscovery HTTPx or provide a valid path with --httpx-path."
        )
    for candidate in found_candidates:
        if _is_projectdiscovery_httpx(candidate):
            return candidate
    raise ValueError(
        "Found 'httpx' in PATH, but it is not ProjectDiscovery HTTPx "
        "(missing -tech-detect/-status-code; likely python3-httpx). "
        "On Kali Linux install 'httpx-toolkit', or pass ProjectDiscovery's binary "
        "with --httpx-path."
    )


def normalize_httpx_targets(targets: Sequence[str], *, scope: str) -> list[str]:
    """Accept only DNS hostnames within the explicitly supplied domain."""
    if isinstance(targets, (str, bytes)):
        raise ValueError("HTTPx requires a sequence of target hosts.")

    if not isinstance(scope, str) or any(ord(char) < 32 or ord(char) == 127 for char in scope):
        raise ValueError("HTTPx requires a valid scope domain.")
    root = scope.strip().lower().removesuffix(".")
    if scoped_subdomain(root, root) != root:
        raise ValueError("HTTPx requires a valid scope domain.")

    normalized: set[str] = set()
    for target in targets:
        if not isinstance(target, str) or any(ord(char) < 32 or ord(char) == 127 for char in target):
            raise ValueError(f"Invalid HTTPx target: {target!r}.")
        hostname = target.strip().lower().removesuffix(".")
        candidate = scoped_subdomain(hostname, root)
        if candidate is None or candidate != hostname:
            raise ValueError(f"Invalid HTTPx target: {target!r}.")
        normalized.add(candidate)

    if not normalized:
        raise ValueError("HTTPx requires at least one target host.")

    return sorted(normalized)


def build_httpx_command(
    httpx_binary: str = DEFAULT_HTTPX_BINARY,
) -> list[str]:
    """Build the fixed HTTPx JSONL fingerprinting command."""
    clean_binary = httpx_binary.strip()
    if not clean_binary:
        raise ValueError("HTTPx requires a binary name or path.")

    return [
        clean_binary,
        "-silent",
        "-no-color",
        "-json",
        "-status-code",
        "-title",
        "-tech-detect",
        "-server",
        "-ip",
        "-cname",
        "-location",
        "-no-fallback",
    ]


def parse_httpx_jsonl(
    output: str,
    *,
    allow_partial_last_line: bool = False,
) -> tuple[dict[str, Any], ...]:
    """Parse HTTPx JSONL stdout into report-ready records."""
    findings: list[dict[str, Any]] = []
    non_empty = [
        (line_number, line)
        for line_number, line in enumerate(output.splitlines(), start=1)
        if line.strip()
    ]

    for index, (line_number, line) in enumerate(non_empty):
        try:
            finding = json.loads(line)
        except json.JSONDecodeError as error:
            if allow_partial_last_line and index == len(non_empty) - 1:
                break
            raise RuntimeError(
                f"HTTPx returned malformed JSONL on line {line_number}."
            ) from error

        if not isinstance(finding, dict):
            raise RuntimeError(
                f"HTTPx returned a non-object JSON value on line {line_number}."
            )

        findings.append(finding)

    return tuple(findings)


def run_httpx(
    targets: Sequence[str],
    *,
    scope: str,
    httpx_binary: str = DEFAULT_HTTPX_BINARY,
    timeout: float | None = DEFAULT_HTTPX_TIMEOUT,
) -> HttpxResult:
    """Probe target hosts with HTTPx, isolating CWD and retaining partial JSONL."""
    normalized_targets = normalize_httpx_targets(targets, scope=scope)
    if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("HTTPx timeout must be a finite positive number.")
    resolved_binary = resolve_httpx_executable(
        None if httpx_binary == DEFAULT_HTTPX_BINARY else httpx_binary
    )
    command = build_httpx_command(resolved_binary)
    status = "completed"
    reason: str | None = None
    interrupted = False

    with ExitStack() as stack:
        run_cwd = stack.enter_context(tempfile.TemporaryDirectory())
        stdin_file = stack.enter_context(tempfile.TemporaryFile())
        stdin_file.write(("\n".join(normalized_targets) + "\n").encode("utf-8"))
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
        except FileNotFoundError as error:
            raise RuntimeError(
                f"HTTPx binary not found: {command[0]}. Install HTTPx or provide "
                "a valid path with --httpx-path."
            ) from error
        except OSError as error:
            raise RuntimeError(f"Unable to start HTTPx: {error}") from error

        return_code: int | None = None
        try:
            while True:
                return_code = process.poll()
                if return_code is not None:
                    break
                elapsed = time.monotonic() - started
                if timeout is not None and elapsed >= timeout:
                    status = "timed_out"
                    reason = f"HTTPx timed out after {timeout:.1f} seconds."
                    break
                time.sleep(
                    min(0.05, max(0.0, timeout - elapsed))
                    if timeout is not None
                    else 0.05
                )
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

    partial_mode = status in {"timed_out", "interrupted"}
    findings = parse_httpx_jsonl(stdout_text, allow_partial_last_line=partial_mode)

    if interrupted:
        raise HttpxInterrupted(
            HttpxResult(
                status="interrupted",
                targets_requested=tuple(normalized_targets),
                findings=findings,
                reason=reason,
            )
        )

    if status == "timed_out":
        return HttpxResult(
            status="timed_out",
            targets_requested=tuple(normalized_targets),
            findings=findings,
            reason=reason,
        )

    if return_code != 0:
        stderr = " ".join(stderr_text.split())
        stderr = stderr[:STDERR_PREVIEW_LIMIT].rstrip() or "no stderr output"
        failure_reason = f"HTTPx failed with exit code {return_code}: {stderr}"
        if findings:
            return HttpxResult(
                status="failed",
                targets_requested=tuple(normalized_targets),
                findings=findings,
                reason=failure_reason,
            )
        raise RuntimeError(failure_reason)

    return HttpxResult(
        status="completed",
        targets_requested=tuple(normalized_targets),
        findings=findings,
    )


def build_skipped_httpx_result(
    targets: Sequence[str],
    reason: str,
    *,
    scope: str,
) -> HttpxResult:
    """Build a skipped HTTPx result without losing passive discoveries."""
    try:
        requested = tuple(normalize_httpx_targets(targets, scope=scope))
    except ValueError:
        requested = ()  # Validation rejected the batch before starting HTTPx.
    return HttpxResult(
        status="skipped",
        targets_requested=requested,
        reason=reason,
    )


def format_httpx_summary(
    result: HttpxResult,
    output_path: str | None = None,
) -> str:
    """Return a concise terminal summary for an HTTPx run."""
    lines = [
        "[+] HTTPX WEB PROBE",
        f"Status          : {result.status}",
        f"Targets requested: {len(result.targets_requested)}",
        f"Records returned : {len(result.findings)}",
    ]

    if result.reason:
        lines.append(f"Reason          : {result.reason}")
    if result.findings:
        lines.extend(["", f"{'CODE':<6} {'URL':<44} TITLE / TECHNOLOGIES"])
        for finding in result.findings[:MAX_SUMMARY_FINDINGS]:
            technologies = finding.get("tech") or []
            if isinstance(technologies, str):
                technologies = [technologies]
            details = " / ".join(
                value
                for value in (
                    str(finding.get("title") or "").strip(),
                    ", ".join(str(value) for value in technologies),
                )
                if value
            )
            lines.append(
                f"{str(finding.get('status_code') or '-'):<6} "
                f"{str(finding.get('url') or finding.get('input') or '-'):<44} "
                f"{details or '-'}"
            )
        if len(result.findings) > MAX_SUMMARY_FINDINGS:
            lines.append(
                f"... {len(result.findings) - MAX_SUMMARY_FINDINGS} more in JSONL output"
            )

    if output_path:
        lines.append(f"JSONL output    : {output_path}")

    return wrap_report(escape_controls("\n".join(lines), multiline=True))


def write_httpx_jsonl(result: HttpxResult, output_path: Path) -> None:
    """Persist completed or partial HTTPx records as JSONL."""
    if result.status != "completed" and not result.findings:
        return

    write_text_atomic(
        output_path,
        "".join(
            json.dumps(finding, sort_keys=True) + "\n"
            for finding in result.findings
        ),
    )
