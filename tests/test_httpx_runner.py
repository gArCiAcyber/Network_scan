"""Tests for HTTPx command execution and passive-discovery orchestration."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import hylianscan
from core.cli import parse_arguments, validate_mode
from modules.httpx_runner import (
    HttpxInterrupted,
    HttpxResult,
    build_httpx_command,
    build_skipped_httpx_result,
    format_httpx_summary,
    parse_httpx_jsonl,
    resolve_httpx_executable,
    run_httpx,
)
from modules.subdomain import ProviderRunResult


HTTPX_JSONL = "\n".join(
    [
        json.dumps(
            {
                "input": "example.test",
                "url": "https://example.test",
                "status_code": 200,
                "title": "Training Portal",
                "tech": ["nginx"],
            }
        ),
        json.dumps(
            {
                "input": "api.example.test",
                "url": "https://api.example.test",
                "status_code": 401,
                "title": "API",
            }
        ),
    ]
)


class HttpxRunnerTests(unittest.TestCase):
    """Validate HTTPx argv, stdin, parsing, and report integration."""

    def test_skipped_summary_does_not_claim_targets_were_probed(self) -> None:
        report = format_httpx_summary(HttpxResult("skipped", ("example.test",), reason="missing"))
        self.assertIn("Targets requested: 1", report)
        self.assertIn("Records returned : 0", report)
        self.assertNotIn("Targets probed", report)
        self.assertNotIn("Live services", report)

    def test_summary_escapes_controls_but_keeps_raw_record(self) -> None:
        finding = {"url": "https://example.test", "status_code": 200, "title": "test\x1b[2J"}
        result = HttpxResult("completed", ("example.test",), (finding,))
        report = format_httpx_summary(result)
        self.assertNotIn("\x1b", report)
        self.assertIn("\\x1b[2J", report)
        self.assertEqual(result.findings[0]["title"], "test\x1b[2J")

    def test_command_collects_web_fingerprints_and_both_schemes(self) -> None:
        command = build_httpx_command("/opt/tools/httpx")

        self.assertEqual(command[0], "/opt/tools/httpx")
        for flag in (
            "-json",
            "-status-code",
            "-title",
            "-tech-detect",
            "-server",
            "-ip",
            "-cname",
            "-location",
            "-no-fallback",
        ):
            self.assertIn(flag, command)

    def test_runner_sends_normalized_targets_over_stdin_and_parses_jsonl(self) -> None:
        popen = subprocess.Popen
        captured_stdin: list[str] = []
        captured_cwd: list[Path] = []

        def launch(command, **kwargs):
            captured_cwd.append(Path(kwargs["cwd"]))
            kwargs["stdin"].seek(0)
            captured_stdin.append(kwargs["stdin"].read().decode("utf-8"))
            kwargs["stdin"].seek(0)
            script = (
                "from pathlib import Path; "
                "Path('resume.cfg').write_text('temp', encoding='utf-8'); "
                f"print({HTTPX_JSONL!r})"
            )
            return popen([sys.executable, "-u", "-c", script], **kwargs)

        with (
            patch(
                "modules.httpx_runner.resolve_httpx_executable",
                return_value="/opt/tools/httpx",
            ),
            patch("modules.httpx_runner.subprocess.Popen", side_effect=launch),
        ):
            result = run_httpx(
                ["Example.test", "api.example.test", "example.test."],
                scope="Example.test.",
                httpx_binary="/opt/tools/httpx",
                timeout=12.0,
            )

        self.assertEqual(captured_stdin, ["api.example.test\nexample.test\n"])
        self.assertFalse(captured_cwd[0].exists())
        self.assertFalse((Path.cwd() / "resume.cfg").exists())
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 2)
        self.assertEqual(result.findings[0]["status_code"], 200)

    def test_resolve_httpx_executable_falls_back_to_httpx_toolkit_and_rejects_python_httpx(self) -> None:
        def which_side_effect(name: str) -> str | None:
            return {"httpx": "/usr/bin/httpx", "httpx-toolkit": "/usr/bin/httpx-toolkit"}.get(name)

        def help_side_effect(command, **kwargs):
            binary = command[0]
            output = (
                "Usage: httpx [OPTIONS] URL"
                if binary == "/usr/bin/httpx"
                else "Flags:\n  -tech-detect\n  -status-code\n"
            )
            return subprocess.CompletedProcess(command, 0, output, "")

        with (
            patch("modules.httpx_runner.shutil.which", side_effect=which_side_effect),
            patch("modules.httpx_runner.subprocess.run", side_effect=help_side_effect),
        ):
            self.assertEqual(resolve_httpx_executable(), "/usr/bin/httpx-toolkit")

        with (
            patch("modules.httpx_runner.shutil.which", side_effect=lambda name: "/usr/bin/httpx" if name == "httpx" else None),
            patch(
                "modules.httpx_runner.subprocess.run",
                return_value=subprocess.CompletedProcess(["httpx"], 0, "Usage: httpx [OPTIONS] URL", ""),
            ),
            self.assertRaisesRegex(ValueError, "httpx-toolkit"),
        ):
            resolve_httpx_executable()

    def test_runner_retains_partial_jsonl_on_timeout(self) -> None:
        popen = subprocess.Popen
        first_record = HTTPX_JSONL.splitlines()[0]

        def launch(command, **kwargs):
            script = (
                "import sys, time; "
                f"print({first_record!r}, flush=True); "
                "sys.stdout.write('{\"url\":\"incomplete'); sys.stdout.flush(); "
                "time.sleep(5)"
            )
            return popen([sys.executable, "-u", "-c", script], **kwargs)

        with (
            patch("modules.httpx_runner.resolve_httpx_executable", return_value="httpx"),
            patch("modules.httpx_runner.subprocess.Popen", side_effect=launch),
        ):
            result = run_httpx(["example.test"], scope="example.test", timeout=0.3)

        self.assertEqual(result.status, "timed_out")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0]["url"], "https://example.test")
        self.assertIn("timed out", result.reason or "")

    def test_httpx_timeout_flag_requires_httpx(self) -> None:
        with patch("sys.argv", ["hylianscan", "example.test", "-s", "--httpx-timeout", "15"]):
            args = parse_arguments()
        with self.assertRaisesRegex(ValueError, "Use --httpx-timeout only together with --httpx"):
            validate_mode(args)

    def test_runner_rejects_invalid_and_out_of_scope_targets_before_execution(self) -> None:
        for target in ("evil.test", "notexample.test", "example.test.evil.test",
                       "good.example.test\nevil.test", "api.example.test\x00",
                       "api.example.test\r", "api.example.test\t", "api.example.test\x7f",
                       "bad_label.example.test", "-bad.example.test", "a..example.test",
                       "https://api.example.test", ".api.example.test", "api.example.test..", ".", "",
                       "a" * 64 + ".example.test", 42):
            with self.subTest(target=target), patch("modules.httpx_runner.subprocess.run") as run:
                with self.assertRaises(ValueError):
                    run_httpx(["example.test", target], scope="example.test")
                run.assert_not_called()
                skipped = build_skipped_httpx_result([target], "invalid target", scope="example.test")
                self.assertEqual(skipped.targets_requested, ())

    def test_runner_rejects_invalid_scope(self) -> None:
        for scope in ("", "example.test\n", "https://example.test", "bad_label.test", 42):
            with self.subTest(scope=scope), patch("modules.httpx_runner.subprocess.run") as run:
                with self.assertRaises(ValueError):
                    run_httpx(["example.test"], scope=scope)
                run.assert_not_called()

    def test_parser_rejects_malformed_jsonl(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "malformed JSONL"):
            parse_httpx_jsonl('{"url":')

    def test_httpx_requires_passive_discovery(self) -> None:
        with patch("sys.argv", ["hylianscan", "example.test", "--httpx"]):
            args = parse_arguments()

        with self.assertRaisesRegex(ValueError, "--subfinder and/or --amass"):
            validate_mode(args)

    @patch("hylianscan.inspect_provider_compatibility", return_value={"status": "tested"})
    def test_passive_workflow_saves_and_exports_httpx_results(self, compatibility) -> None:
        httpx_result = HttpxResult(
            status="completed",
            targets_requested=("api.example.test", "example.test"),
            findings=tuple(json.loads(line) for line in HTTPX_JSONL.splitlines()),
        )

        with tempfile.TemporaryDirectory() as temporary_dir:
            output_path = Path(temporary_dir) / "subdomains.txt"
            json_output_path = Path(temporary_dir) / "subdomains.json"

            with (
                patch("hylianscan.resolve_provider_executable"),
                patch(
                    "hylianscan.run_subfinder",
                    return_value=ProviderRunResult(
                        ["api.example.test"], "completed", 0
                    ),
                ),
                patch("hylianscan.run_httpx", return_value=httpx_result) as runner,
            ):
                summary = hylianscan.run_passive_subdomain_discovery(
                    domain="example.test",
                    providers=["subfinder"],
                    output_path=output_path,
                    json_output_path=json_output_path,
                    httpx_enabled=True,
                    quiet=True,
                )

            runner.assert_called_once_with(
                ["example.test", "api.example.test"],
                scope="example.test",
            )
            self.assertTrue(output_path.with_name("httpx.jsonl").is_file())
            document = json.loads(json_output_path.read_text(encoding="utf-8"))

        self.assertEqual(document["enrichment"]["httpx"]["status"], "completed")
        self.assertEqual(document["enrichment"]["httpx"]["live_services"], 2)
        self.assertIn("[+] HTTPX WEB PROBE", summary)
        self.assertIn("https://example.test", summary)

    @patch("hylianscan.inspect_provider_compatibility", return_value={"status": "tested"})
    def test_httpx_receives_dnsx_filtered_results(self, compatibility) -> None:
        httpx_result = HttpxResult(
            status="completed",
            targets_requested=("example.test", "live.example.test"),
            findings=(),
        )

        with tempfile.TemporaryDirectory() as temporary_dir:
            with (
                patch("hylianscan.resolve_provider_executable"),
                patch(
                    "hylianscan.run_subfinder",
                    return_value=ProviderRunResult(
                        ["dead.example.test", "live.example.test"], "completed", 0
                    ),
                ),
                patch(
                    "hylianscan.run_dnsx",
                    return_value=ProviderRunResult(
                        ["live.example.test"], "completed", 0
                    ),
                ) as dnsx,
                patch("hylianscan.run_httpx", return_value=httpx_result) as httpx,
            ):
                hylianscan.run_passive_subdomain_discovery(
                    domain="example.test",
                    providers=["subfinder", "dnsx"],
                    output_path=Path(temporary_dir) / "subdomains.txt",
                    httpx_enabled=True,
                    quiet=True,
                )

        dnsx.assert_called_once()
        httpx.assert_called_once_with(["example.test", "live.example.test"], scope="example.test")


if __name__ == "__main__":
    unittest.main()
