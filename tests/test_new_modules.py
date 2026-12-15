"""Tests for new Hylianscan modules: recommender, internetdb, diff_engine, ntlm."""

from __future__ import annotations

import io
import json
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from modules.recommender import (
    OPSEC_ENUMERATION,
    OPSEC_PASSIVE,
    OPSEC_SAFE_READ,
    RecommendationReport,
    ToolSuggestion,
    build_recommendations,
    check_tool_availability,
    format_recommendations,
    format_recommendations_markdown,
    to_dict,
)
from modules.internetdb import (
    InternetDBRecord,
    format_internetdb_summary,
    query_internetdb_ip,
    query_internetdb_for_addresses,
)
from modules.diff_engine import (
    build_report_diff,
    format_diff_summary,
)
from modules.probes.ntlm import (
    NTLM_NEGOTIATE_BASE64,
    decode_ntlm_challenge,
    decode_ntlm_challenge_base64,
    extract_ntlm_info_from_http,
    http_advertises_ntlm,
)
from modules.tcp_scanner import PortScanResult, ScanResult


# ---------------------------------------------------------------------------
# Recommender tests
# ---------------------------------------------------------------------------
class RecommenderTests(unittest.TestCase):
    """Validate the recommender engine."""

    def _make_scan_result(self, ports, banners=None, tls=None):
        banners = banners or {}
        tls = tls or {}
        open_ports = tuple(
            PortScanResult(
                port=p,
                service="HTTP" if p in (80, 443, 8080, 8443) else "OPEN",
                banner=banners.get(p),
                response_time=0.01,
                web_url=None,
                address="93.184.216.34",
                address_family="ipv4",
                tls=tls.get(p),
            )
            for p in ports
        )
        return ScanResult(
            target_host="example.com",
            resolved_ip="93.184.216.34",
            scanned_ports=len(ports),
            open_ports=open_ports,
            duration=1.0,
        )

    def test_web_port_generates_ffuf_and_nuclei_suggestions(self):
        result = self._make_scan_result([80])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("ffuf", tools)
        self.assertIn("nuclei", tools)
        self.assertIn("subfinder", tools)  # domain target always gets subfinder

    def test_real_tls_san_shape_and_numeric_ipv6_target(self):
        result = self._make_scan_result([443], tls={443: {
            "certificate": {"subject_alt_names": {"dns_names": ["*.example.test"]}}
        }})
        result = replace(result, target_host="2001:db8::1", resolved_ip="2001:db8::1",
                         open_ports=(replace(result.open_ports[0], address="2001:db8::1"),))
        report = build_recommendations(result)
        self.assertTrue(any(s.evidence_service == "vhost" for s in report.suggestions))
        self.assertFalse(any(s.tool == "subfinder" for s in report.suggestions))
        self.assertTrue(any("https://[2001:db8::1]" in s.command for s in report.suggestions))

    def test_profiles_do_not_combine_ports_on_different_addresses(self):
        result = self._make_scan_result([88, 389, 445])
        result = replace(result, open_ports=tuple(
            replace(f, address=f"192.0.2.{i}") for i, f in enumerate(result.open_ports, 1)
        ))
        report = build_recommendations(result)
        self.assertNotIn("Active Directory Domain Controller", report.profiles)

    def test_untrusted_names_cannot_inject_suggested_commands(self):
        result = self._make_scan_result([443], tls={443: {
            "certificate": {"san": ["bad.test'; touch /tmp/untrusted; '"]}
        }})
        self.assertFalse(any(s.evidence_service == "vhost"
                             for s in build_recommendations(result).suggestions))
        with self.assertRaises(ValueError):
            build_recommendations(replace(result, target_host="example.com;whoami"))

    def test_main_recommender_quiet_preserves_json_and_saves_markdown(self):
        import hylianscan
        from modules.target import TargetInfo
        result = self._make_scan_result([80])
        target = TargetInfo(raw_input="example.com", target_host="example.com",
                            resolved_ip=result.resolved_ip, is_ip_address=False)
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            output = io.StringIO()
            with (
                patch("sys.argv", ["hylianscan", "example.com", "-p", "80", "-r", "-o", "--json-output", "--quiet"]),
                patch("hylianscan.resolve_target", return_value=target),
                patch("hylianscan.resolve_output_workspace", return_value=workspace),
                patch("hylianscan.run_port_scan", return_value=result) as scan,
                redirect_stdout(output),
            ):
                hylianscan.main()
            self.assertTrue(scan.call_args.kwargs.get("service_probing", True))
            self.assertNotIn("\x1b", output.getvalue())
            self.assertIn("RECOMMENDED NEXT STEPS", output.getvalue())
            self.assertIn("ffuf", (workspace / "next_steps.md").read_text(encoding="utf-8"))
            document = json.loads((workspace / "tcp_results.json").read_text(encoding="utf-8"))
            self.assertEqual(document["schema"], {"name": "hylianscan_tcp_scan", "version": 2})
            self.assertEqual(document["results"]["open_ports"][0]["port"], 80)

    def test_ad_profile_detected_and_ldap_kerbrute_recommended(self):
        result = self._make_scan_result([88, 389, 445, 636])
        report = build_recommendations(result)
        self.assertIn("Active Directory Domain Controller", report.profiles)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("kerbrute", tools)
        self.assertIn("ldapsearch", tools)
        self.assertIn("nxc", tools)

    def test_ssh_port_generates_ssh_audit(self):
        result = self._make_scan_result([22])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("ssh-audit", tools)

    def test_smtp_port_generates_swaks(self):
        result = self._make_scan_result([25])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("swaks", tools)

    def test_database_ports_generate_nxc(self):
        for port in (3306, 5432, 1433):
            with self.subTest(port=port):
                result = self._make_scan_result([port])
                report = build_recommendations(result)
                tools = {s.tool for s in report.suggestions}
                self.assertIn("nxc", tools)

    def test_redis_port_generates_redis_cli(self):
        result = self._make_scan_result([6379])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("redis-cli", tools)

    def test_ftp_port_generates_anonymous_check(self):
        result = self._make_scan_result([21])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("nxc", tools)

    def test_dns_port_generates_dig_zone_transfer(self):
        result = self._make_scan_result([53])
        report = build_recommendations(result)
        commands = [s.command for s in report.suggestions if s.tool == "dig"]
        self.assertTrue(any("AXFR" in c for c in commands))

    def test_https_generates_testssl(self):
        result = self._make_scan_result([443])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("testssl.sh", tools)

    def test_cloudflare_banner_adds_rate_limiting_and_bypass(self):
        result = self._make_scan_result(
            [80],
            banners={80: "HTTP/1.1 200 OK\r\nServer: cloudflare\r\ncf-ray: abc\r\n\r\n"},
        )
        report = build_recommendations(result)
        ffuf_cmds = [s for s in report.suggestions if s.tool == "ffuf"]
        self.assertTrue(any("-rl 10" in s.command for s in ffuf_cmds))
        curl_cmds = [s for s in report.suggestions if s.tool == "curl"]
        self.assertTrue(len(curl_cmds) >= 1)

    def test_wordpress_banner_triggers_wpscan(self):
        result = self._make_scan_result(
            [80],
            banners={80: "HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.2\r\nX-Generator: WordPress\r\n\r\n"},
        )
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        self.assertIn("wpscan", tools)

    def test_tls_san_triggers_vhost_enumeration(self):
        tls_data = {
            "status": "collected",
            "certificate": {
                "san": ["*.cdn.example.com", "example.com"],
            },
        }
        result = self._make_scan_result([443], tls={443: tls_data})
        report = build_recommendations(result)
        vhost = [s for s in report.suggestions if s.evidence_service == "vhost"]
        self.assertTrue(len(vhost) >= 1)

    def test_internetdb_enrichment_adds_port_and_cve_suggestions(self):
        result = self._make_scan_result([80])
        idb = InternetDBRecord(
            ip="93.184.216.34",
            status="completed",
            ports=(80, 443, 8080, 9200),
            vulns=("CVE-2024-1234", "CVE-2024-5678"),
        )
        report = build_recommendations(result, internetdb_record=idb)
        hylianscan_cmd = [s for s in report.suggestions if s.tool == "hylianscan"]
        self.assertTrue(len(hylianscan_cmd) >= 1)
        nuclei_cve = [s for s in report.suggestions if "CVE-2024" in s.reason]
        self.assertTrue(len(nuclei_cve) >= 1)

    def test_suggestions_are_sorted_by_priority(self):
        result = self._make_scan_result([22, 80, 443, 3306])
        report = build_recommendations(result)
        priorities = [s.priority for s in report.suggestions]
        self.assertEqual(priorities, sorted(priorities))

    def test_deduplication_removes_identical_commands(self):
        result = self._make_scan_result([80])
        report = build_recommendations(result)
        commands = [(s.tool, s.command) for s in report.suggestions]
        self.assertEqual(len(commands), len(set(commands)))

    def test_check_tool_availability_fills_available_field(self):
        result = self._make_scan_result([80])
        report = build_recommendations(result)
        with patch("modules.recommender.shutil.which", return_value=None):
            report = check_tool_availability(report)
        for s in report.suggestions:
            self.assertIsNotNone(s.available)
            self.assertFalse(s.available)

    def test_format_recommendations_produces_terminal_output(self):
        result = self._make_scan_result([22, 80])
        report = build_recommendations(result)
        report = check_tool_availability(report)
        text = format_recommendations(report)
        self.assertIn("RECOMMENDED NEXT STEPS", text)
        self.assertIn("example.com", text)

    def test_format_recommendations_markdown_produces_table(self):
        result = self._make_scan_result([22, 80])
        report = build_recommendations(result)
        md = format_recommendations_markdown(report)
        self.assertIn("| # | OPSEC | Tool |", md)
        self.assertIn("example.com", md)

    def test_to_dict_serializes_report(self):
        result = self._make_scan_result([80])
        report = build_recommendations(result)
        data = to_dict(report)
        self.assertEqual(data["target_host"], "example.com")
        self.assertIsInstance(data["suggestions"], list)
        self.assertTrue(all("tool" in s for s in data["suggestions"]))

    def test_empty_scan_produces_only_subfinder(self):
        result = self._make_scan_result([])
        report = build_recommendations(result)
        tools = {s.tool for s in report.suggestions}
        # Only subfinder for domain target with no open ports
        self.assertEqual(tools, {"subfinder"})

    def test_ipv6_host_gets_brackets_in_commands(self):
        open_ports = (
            PortScanResult(
                port=22, service="SSH", banner=None, response_time=0.01,
                web_url=None, address="2001:db8::1", address_family="ipv6",
            ),
        )
        result = ScanResult(
            target_host="2001:db8::1",
            resolved_ip="2001:db8::1",
            scanned_ports=1,
            open_ports=open_ports,
            duration=0.5,
        )
        report = build_recommendations(result)
        ssh_cmds = [s for s in report.suggestions if s.tool == "ssh-audit"]
        self.assertTrue(any("[2001:db8::1]" in s.command for s in ssh_cmds))


# ---------------------------------------------------------------------------
# InternetDB tests
# ---------------------------------------------------------------------------
class InternetDBTests(unittest.TestCase):
    """Validate InternetDB client behavior without network access."""

    def test_private_ip_returns_skipped(self):
        record = query_internetdb_ip("192.168.1.1")
        self.assertEqual(record.status, "skipped_non_global")

    def test_loopback_returns_skipped(self):
        record = query_internetdb_ip("127.0.0.1")
        self.assertEqual(record.status, "skipped_non_global")

    def test_invalid_ip_returns_invalid(self):
        record = query_internetdb_ip("not-an-ip")
        self.assertEqual(record.status, "invalid")

    def test_ipv6_link_local_skipped(self):
        record = query_internetdb_ip("fe80::1%eth0")
        self.assertEqual(record.status, "skipped_non_global")

    def test_successful_response_parsing(self):
        fake_response = json.dumps({
            "ip": "1.2.3.4",
            "ports": [80, 443],
            "hostnames": ["example.com"],
            "cpes": ["cpe:/a:apache:httpd:2.4"],
            "tags": ["cloud"],
            "vulns": ["CVE-2024-0001"],
        }).encode()

        mock_response = Mock()
        mock_response.read.return_value = fake_response
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=False)

        with patch("modules.internetdb.urlopen", return_value=mock_response):
            record = query_internetdb_ip("1.2.3.4")

        self.assertEqual(record.status, "completed")
        self.assertEqual(record.ports, (80, 443))
        self.assertEqual(record.hostnames, ("example.com",))
        self.assertEqual(record.vulns, ("CVE-2024-0001",))

    def test_404_returns_not_indexed(self):
        from urllib.error import HTTPError
        with patch("modules.internetdb.urlopen", side_effect=HTTPError(None, 404, "Not Found", {}, None)):
            record = query_internetdb_ip("8.8.8.8")
        self.assertEqual(record.status, "not_indexed")

    def test_to_dict_round_trips(self):
        record = InternetDBRecord("1.2.3.4", "completed", ports=(80,), vulns=("CVE-2024-0001",))
        d = record.to_dict()
        self.assertEqual(d["ip"], "1.2.3.4")
        self.assertEqual(d["ports"], [80])

    def test_query_for_addresses_deduplicates(self):
        with patch("modules.internetdb.query_internetdb_ip") as mock:
            mock.return_value = InternetDBRecord("10.0.0.1", "skipped_non_global")
            results = query_internetdb_for_addresses(["10.0.0.1", "10.0.0.1", "10.0.0.1"])
        self.assertEqual(len(results), 1)
        mock.assert_called_once()

    def test_format_internetdb_summary_includes_ip(self):
        record = InternetDBRecord("1.2.3.4", "completed", ports=(80, 443))
        text = format_internetdb_summary([record])
        self.assertIn("1.2.3.4", text)
        self.assertIn("80, 443", text)


# ---------------------------------------------------------------------------
# Diff engine tests
# ---------------------------------------------------------------------------
class DiffEngineTests(unittest.TestCase):
    """Validate attack-surface diff engine."""

    def _make_tcp_report(self, ports, ip="93.184.216.34"):
        return {
            "schema": {"name": "hylianscan_tcp_scan", "version": 2},
            "scan": {"target": {"resolved_ip": ip}},
            "results": {
                "open_ports": [
                    {"port": p, "address": ip, "banner": {"raw": f"Service on {p}"}}
                    for p in ports
                ],
            },
        }

    def _make_passive_report(self, subdomains, urls=None):
        return {
            "schema": {"name": "hylianscan_passive_subdomain_discovery", "version": 1},
            "results": {"subdomains": subdomains},
            "enrichment": {
                "httpx": {
                    "results": [{"url": u} for u in (urls or [])],
                },
            },
        }

    def test_tcp_diff_detects_added_and_removed_ports(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "base.json"
            curr = Path(d) / "curr.json"
            base.write_text(json.dumps(self._make_tcp_report([22, 80])))
            curr.write_text(json.dumps(self._make_tcp_report([80, 443])))

            diff = build_report_diff(str(base), str(curr))

        self.assertEqual(diff["mode"], "tcp")
        self.assertIn("93.184.216.34:443", diff["added_endpoints"])
        self.assertIn("93.184.216.34:22", diff["removed_endpoints"])

    def test_passive_diff_detects_new_subdomains(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "base.json"
            curr = Path(d) / "curr.json"
            base.write_text(json.dumps(self._make_passive_report(["a.test", "b.test"])))
            curr.write_text(json.dumps(self._make_passive_report(["b.test", "c.test"])))

            diff = build_report_diff(str(base), str(curr))

        self.assertEqual(diff["mode"], "passive_subdomain")
        self.assertEqual(diff["added_subdomains"], ["c.test"])
        self.assertEqual(diff["removed_subdomains"], ["a.test"])

    def test_incompatible_schemas_raise(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "base.json"
            curr = Path(d) / "curr.json"
            base.write_text(json.dumps(self._make_tcp_report([80])))
            curr.write_text(json.dumps(self._make_passive_report(["a.test"])))

            with self.assertRaises(ValueError, msg="Cannot diff incompatible"):
                build_report_diff(str(base), str(curr))

    def test_missing_file_raises(self):
        with self.assertRaises(ValueError, msg="does not exist"):
            build_report_diff("/nonexistent/base.json", "/nonexistent/curr.json")

    def test_format_diff_summary_tcp(self):
        diff = {
            "mode": "tcp",
            "baseline": "base.json",
            "current": "curr.json",
            "added_endpoints": ["1.2.3.4:443"],
            "removed_endpoints": ["1.2.3.4:22"],
            "changed_endpoints": [],
        }
        text = format_diff_summary(diff)
        self.assertIn("[+] Open 1.2.3.4:443", text)
        self.assertIn("[-] Absent 1.2.3.4:22", text)


# ---------------------------------------------------------------------------
# NTLM probe tests
# ---------------------------------------------------------------------------
class NTLMProbeTests(unittest.TestCase):
    """Validate NTLM Type-2 Challenge decoder."""

    def test_negotiate_base64_is_valid(self):
        import base64
        raw = base64.b64decode(NTLM_NEGOTIATE_BASE64)
        self.assertTrue(raw.startswith(b"NTLMSSP\x00"))

    def test_decode_type2_extracts_target_name_and_av_pairs(self):
        # Minimal synthetic Type-2 message:
        # Signature(8) + Type(4)=2 + TargetName(2+2+4) + Flags(4) + Challenge(8)
        import struct
        target_name = "TESTDOMAIN".encode("utf-16-le")
        # TargetInfo AV pairs: NbDomainName(id=2) = "TESTDOM"
        nb_domain = "TESTDOM".encode("utf-16-le")
        av_pair = struct.pack("<HH", 2, len(nb_domain)) + nb_domain
        av_terminator = struct.pack("<HH", 0, 0)
        target_info = av_pair + av_terminator

        # Build message
        flags = 0x02028233  # Unicode + TargetInfo + Version (0x02000000)
        target_offset = 56  # After header
        info_offset = target_offset + len(target_name)

        msg = bytearray()
        msg += b"NTLMSSP\x00"                                    # Signature
        msg += struct.pack("<I", 2)                               # Type
        msg += struct.pack("<HHI", len(target_name), len(target_name), target_offset)  # TargetName
        msg += struct.pack("<I", flags)                           # Flags
        msg += b"\x00" * 8                                        # Challenge
        msg += b"\x00" * 8                                        # Reserved
        msg += struct.pack("<HHI", len(target_info), len(target_info), info_offset)  # TargetInfo
        # Version: 10.0.19041
        msg += struct.pack("<BBH", 10, 0, 19041) + b"\x00" * 4
        msg += target_name
        msg += target_info

        result = decode_ntlm_challenge(bytes(msg))
        self.assertIsNotNone(result)
        self.assertEqual(result["target_name"], "TESTDOMAIN")
        self.assertEqual(result["nb_domain_name"], "TESTDOM")
        self.assertEqual(result["os_version"], "10.0.19041")

    def test_decode_invalid_returns_none(self):
        self.assertIsNone(decode_ntlm_challenge(b"not ntlmssp"))
        self.assertIsNone(decode_ntlm_challenge(b""))
        self.assertIsNone(decode_ntlm_challenge(b"NTLMSSP\x00\x01\x00\x00\x00"))  # Type 1

    def test_decode_base64_handles_empty_and_invalid(self):
        self.assertIsNone(decode_ntlm_challenge_base64(""))
        self.assertIsNone(decode_ntlm_challenge_base64("not-base64!!!"))

    def test_http_advertises_ntlm_detects_bare_ntlm_header(self):
        banner = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\n\r\n"
        self.assertTrue(http_advertises_ntlm(banner))

    def test_http_advertises_ntlm_ignores_token_with_data(self):
        banner = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM TlRMTVNTUAABAAAA\r\n\r\n"
        self.assertFalse(http_advertises_ntlm(banner))

    def test_http_advertises_ntlm_negative(self):
        self.assertFalse(http_advertises_ntlm(None))
        self.assertFalse(http_advertises_ntlm("HTTP/1.1 200 OK\r\n\r\n"))

    def test_extract_ntlm_info_from_http_with_type2(self):
        import base64
        import struct
        # Build a minimal Type-2 with target name
        target = "DC01".encode("utf-16-le")
        flags = 0x00028233
        target_offset = 56
        msg = bytearray()
        msg += b"NTLMSSP\x00"
        msg += struct.pack("<I", 2)
        msg += struct.pack("<HHI", len(target), len(target), target_offset)
        msg += struct.pack("<I", flags)
        msg += b"\x00" * 8  # Challenge
        msg += b"\x00" * 8  # Reserved
        msg += struct.pack("<HHI", 0, 0, target_offset + len(target))  # Empty TargetInfo
        msg += struct.pack("<BBH", 10, 0, 19041) + b"\x00" * 4  # Version
        msg += target
        token = base64.b64encode(bytes(msg)).decode()
        banner = f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {token}\r\n\r\n"
        result = extract_ntlm_info_from_http(banner)
        self.assertIsNotNone(result)
        self.assertEqual(result.get("target_name"), "DC01")


# ---------------------------------------------------------------------------
# CLI flag integration tests
# ---------------------------------------------------------------------------
class RecommenderCLITests(unittest.TestCase):
    """Validate -r/--recommender CLI integration."""

    def test_recommender_flag_rejected_with_nmap_xml(self):
        with patch("sys.argv", ["hylianscan", "--nmap-xml", "scan.xml", "-r"]):
            with redirect_stderr(io.StringIO()):
                from core.cli import parse_arguments, validate_mode
                try:
                    args = parse_arguments()
                    with self.assertRaises(ValueError):
                        validate_mode(args)
                except SystemExit as exc:
                    self.assertNotEqual(exc.code, 0)

    def test_recommender_flag_rejected_with_passive(self):
        with patch("sys.argv", ["hylianscan", "example.com", "--subfinder", "-r"]):
            with redirect_stderr(io.StringIO()):
                from core.cli import parse_arguments, validate_mode
                try:
                    args = parse_arguments()
                    with self.assertRaises(ValueError):
                        validate_mode(args)
                except SystemExit as exc:
                    self.assertNotEqual(exc.code, 0)

    def test_recommender_flag_accepted_with_tcp(self):
        with patch("sys.argv", ["hylianscan", "example.com", "-r"]):
            from core.cli import parse_arguments, validate_mode
            args = parse_arguments()
            validate_mode(args)
            self.assertTrue(args.recommender)


if __name__ == "__main__":
    unittest.main()
