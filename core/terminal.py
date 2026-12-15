"""Terminal management helpers for hylianscan."""

import os
import shutil
import sys
import textwrap
import threading
import unicodedata

from core.colors import CLEAR_LINE


_OUTPUT_LOCK = threading.Lock()


def escape_controls(text: str, multiline: bool = False) -> str:
    """Make untrusted terminal controls visible without changing stored evidence."""
    return "".join(
        char if (multiline and char in "\n\t") or unicodedata.category(char) not in {"Cc", "Cf"}
        else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def wrap_report(text: str) -> str:
    """Wrap plain report lines to the terminal width without dropping evidence."""
    width = max(20, shutil.get_terminal_size(fallback=(100, 24)).columns)
    return "\n".join(
        textwrap.fill(line, width=width, subsequent_indent="  ",
                      replace_whitespace=False, drop_whitespace=True)
        if line else ""
        for line in text.splitlines()
    )


def format_separator() -> str:
    """Keep the traditional 72-hyphen separator within the report width."""
    return "-" * min(72, max(20, shutil.get_terminal_size(fallback=(100, 24)).columns))


def write_encoded(text: str) -> None:
    encoding = sys.stdout.encoding or "utf-8"
    sys.stdout.write(text.encode(encoding, errors="backslashreplace").decode(encoding))


def print_report(text: str) -> None:
    """Print reports even when the terminal cannot represent collected text."""
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, errors="backslashreplace").decode(encoding))


def clear_screen() -> None:
    """Clear the active terminal screen."""
    command = "cls" if os.name == "nt" else "clear"
    os.system(command)


def write_dynamic_line(message: str) -> None:
    """Safely overwrite the current terminal line."""
    with _OUTPUT_LOCK:
        write_encoded(f"\r{CLEAR_LINE}{message}")
        sys.stdout.flush()


def clear_dynamic_line() -> None:
    """Clear the current dynamic terminal line."""
    with _OUTPUT_LOCK:
        write_encoded(f"\r{CLEAR_LINE}")
        sys.stdout.flush()


def print_safe(message: str = "") -> None:
    """Print a complete line without racing dynamic output."""
    with _OUTPUT_LOCK:
        write_encoded(f"\r{CLEAR_LINE}{message}\n")
        sys.stdout.flush()
