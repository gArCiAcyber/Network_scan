"""Regression tests for Hylianscan recon framework evolutions (Wave P4 & P5)."""

from __future__ import annotations

import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

import hylianscan
from core.cli import load_target_list, parse_arguments, validate_mode
from core.output import resolve_export_urls_path, save_live_urls
from modules import banner_grabber
from modules.probes import database as db_probe
from modules.probes import starttls as starttls_probe
from modules.subdomain import filter_wildcard_subdomains
from modules.target import ResolvedAddress, TargetInfo, TargetResolutionError
from modules.tcp_scanner import PortScanResult, ScanResult, probe_open_service, scan_tcp_ports


class ReconEvolutionTests(unittest.TestCase):
    """Validate LDAP STARTTLS, MySQL/PostgreSQL, HTTP GET fallback, wildcard DNS, URL export, and -iL."""

    def test_ldap_starttls_extended_response_upgrades_on_success_and_rejects_nonzero(self) -> None:
        # ASN.1 BER LDAPMessage(id=1, ExtendedResponse(resultCode=0, matchedDN="", diagnosticMessage=""))
        ready_ber = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"
        self.assertEqual(starttls_probe.parse_ldap_extended_response_code(ready_ber), 0)

        client = Mock()
        client.gettimeout.return_value = 1.0
        client.recv.side_effect = [ready_ber]
        with patch.object(
            starttls_probe,
            "complete_tls_upgrade_probe",
            return_value=("LDAPv3 StartTLS: ready (resultCode=0)", {"status": "collected"}, {"name": "ldap"}),
        ) as upgrade:
            banner, tls, probe = banner_grabber.grab_service_banner(client, "ldap.example.test", 389)

        client.sendall.assert_called_once_with(starttls_probe.LDAP_STARTTLS_PAYLOAD)
        upgrade.assert_called_once()
        self.assertEqual(banner, "LDAPv3 StartTLS: ready (resultCode=0)")
        self.assertEqual(tls, {"status": "collected"})

        # Rejected (resultCode=2 protocolError)
        rejected_ber = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"
        client_rej = Mock()
        client_rej.gettimeout.return_value = 1.0
        client_rej.recv.side_effect = [rejected_ber]
        banner_rej, tls_rej, probe_rej = banner_grabber.grab_service_banner(
            client_rej, "ldap.example.test", 389
        )
        self.assertIn("rejected (resultCode=2)", banner_rej or "")
        self.assertIsNone(tls_rej)
        self.assertFalse(probe_rej["starttls"]["supported"])

    def test_mysql_greeting_decodes_handshake_v10_and_error_packets(self) -> None:
        payload = b"\x0a8.4.2-commercial\x00\x01\x00\x00\x00abcdef"
        frame = len(payload).to_bytes(3, "little") + b"\x00" + payload
        client = Mock()
        client.gettimeout.return_value = 1.0
        client.recv.side_effect = [frame]

        banner, tls, probe = banner_grabber.grab_service_banner(client, "db.example.test", 3306)
        self.assertEqual(banner, "MySQL protocol v10: 8.4.2-commercial")
        self.assertIsNone(tls)
        self.assertEqual(probe["method"], "mysql_handshake")

        err_payload = b"\xff\x15\x04#HY000Host '10.0.0.5' is not allowed"
        err_frame = len(err_payload).to_bytes(3, "little") + b"\x00" + err_payload
        self.assertEqual(
            db_probe.decode_mysql_greeting(err_frame),
            "MySQL error: Host '10.0.0.5' is not allowed",
        )

    def test_postgres_sslrequest_handles_supported_and_declined_responses(self) -> None:
        client_yes = Mock()
        client_yes.gettimeout.return_value = 1.0
        client_yes.recv.return_value = b"S"
        with patch.object(
            db_probe,
            "complete_tls_upgrade_probe",
            return_value=("PostgreSQL SSLRequest: S (TLS supported)", {"status": "collected"}, {"name": "postgresql"}),
        ) as upgrade:
            banner, tls, _probe = banner_grabber.grab_service_banner(client_yes, "pg.example.test", 5432)

        client_yes.sendall.assert_called_once_with(db_probe.POSTGRES_SSL_REQUEST_PAYLOAD)
        upgrade.assert_called_once()
        self.assertIn("TLS supported", banner or "")
        self.assertEqual(tls, {"status": "collected"})

        client_no = Mock()
        client_no.gettimeout.return_value = 1.0
        client_no.recv.return_value = b"N"
        banner_no, tls_no, probe_no = banner_grabber.grab_service_banner(client_no, "pg.example.test", 5432)
        self.assertIn("TLS disabled", banner_no or "")
        self.assertIsNone(tls_no)
        self.assertFalse(probe_no["starttls"]["supported"])

    def test_http_405_on_head_triggers_bounded_get_fallback_on_localhost(self) -> None:
        requests_seen: list[bytes] = []
        ready = threading.Event()

        def serve(server_sock: socket.socket) -> None:
            ready.set()
            for _ in range(2):
                try:
                    conn, _ = server_sock.accept()
                except OSError:
                    break
                with conn:
                    conn.settimeout(2.0)
                    req = conn.recv(1024)
                    requests_seen.append(req)
                    if req.startswith(b"HEAD "):
                        conn.sendall(
                            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\n\r\n"
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nServer: HylianAPI/2.0\r\nContent-Length: 4\r\n\r\nbody"
                        )

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
            server.listen(2)
            thread = threading.Thread(target=serve, args=(server,), daemon=True)
            thread.start()
            ready.wait(timeout=2.0)

            initial = PortScanResult(
                port=port,
                service="HTTP",
                banner=None,
                response_time=0.01,
                web_url=f"http://127.0.0.1:{port}",
                address="127.0.0.1",
                address_family="ipv4",
            )
            with patch.object(banner_grabber, "HTTP_PORTS", banner_grabber.HTTP_PORTS | {port}), patch(
                "modules.tcp_scanner.HTTP_PORTS", banner_grabber.HTTP_PORTS | {port}
            ), patch.object(
                banner_grabber,
                "find_probe_definition",
                side_effect=lambda p: banner_grabber.find_probe_definition.__wrapped__(80)
                if hasattr(banner_grabber.find_probe_definition, "__wrapped__")
                else next(pr for pr in banner_grabber.PROTOCOL_PROBE_REGISTRY if 80 in pr.ports),
            ):
                probed = probe_open_service("127.0.0.1", "127.0.0.1", initial, timeout=1.0)
            thread.join(timeout=2.0)

        self.assertEqual(len(requests_seen), 2)
        self.assertTrue(requests_seen[0].startswith(b"HEAD / "))
        self.assertTrue(requests_seen[1].startswith(b"GET / "))
        self.assertIn("200 OK", probed.banner or "")
        self.assertIn("Server: HylianAPI/2.0", probed.banner or "")
        self.assertEqual(probed.probe["method"], "http_get_fallback")

    def test_scan_tcp_ports_skips_probing_when_service_probing_is_false(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
            server.listen(2)
            accept_count = 0

            def accept_once() -> None:
                nonlocal accept_count
                server.settimeout(1.0)
                while True:
                    try:
                        conn, _ = server.accept()
                    except OSError:
                        break
                    accept_count += 1
                    conn.close()

            worker = threading.Thread(target=accept_once, daemon=True)
            worker.start()
            with patch("modules.tcp_scanner.probe_open_service") as probe_mock:
                result = scan_tcp_ports(
                    "127.0.0.1",
                    "127.0.0.1",
                    ports=[port],
                    timeout=0.5,
                    max_workers=1,
                    service_probing=False,
                )
            server.close()
            worker.join(timeout=1.0)

        probe_mock.assert_not_called()
        self.assertEqual(len(result.open_ports), 1)
        self.assertEqual(result.open_ports[0].port, port)

    def test_wildcard_dns_filtering_removes_wildcard_only_candidates(self) -> None:
        def fake_getaddrinfo(host: str, *_args, **_kwargs):
            if host.startswith("hylianscan-wc-") or host == "wild.example.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.99", 0))]
            if host == "real.example.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", 0))]
            raise socket.gaierror("NXDOMAIN")

        with patch("modules.subdomain.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            kept, metadata = filter_wildcard_subdomains(
                "example.test",
                ["wild.example.test", "real.example.test", "dead.example.test"],
            )

        self.assertEqual(kept, ["real.example.test"])
        self.assertTrue(metadata["detected"])
        self.assertEqual(metadata["wildcard_ips"], ["203.0.113.99"])
        self.assertEqual(metadata["filtered_count"], 2)

    def test_export_urls_and_multi_target_input_list_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            targets_file = Path(directory) / "targets.txt"
            targets_file.write_text(
                "# Authorized lab targets\n\nweb.example.test\ndead.example.test\nWEB.example.test\n",
                encoding="utf-8",
            )
            self.assertEqual(load_target_list(str(targets_file)), ["web.example.test", "dead.example.test"])

            json_out = Path(directory) / "batch.json"
            urls_out = Path(directory) / "urls.txt"
            txt_out = Path(directory) / "batch.txt"

            target_obj = TargetInfo(
                raw_input="web.example.test",
                target_host="web.example.test",
                resolved_ip="127.0.0.1",
                is_ip_address=False,
                addresses=(ResolvedAddress("127.0.0.1", socket.AF_INET),),
            )
            scan_result = ScanResult(
                target_host="web.example.test",
                resolved_ip="127.0.0.1",
                scanned_ports=2,
                open_ports=(
                    PortScanResult(
                        port=8080,
                        service="HTTP",
                        banner="HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n",
                        response_time=0.01,
                        web_url="http://127.0.0.1:8080",
                        address="127.0.0.1",
                        address_family="ipv4",
                    ),
                ),
                duration=0.02,
            )

            def resolve_side_effect(host: str, **_kwargs):
                if host == "dead.example.test":
                    raise TargetResolutionError("Could not resolve target: dead.example.test")
                return target_obj

            stdout = io.StringIO()
            with (
                patch(
                    "sys.argv",
                    [
                        "hylianscan",
                        "-iL",
                        str(targets_file),
                        "-p",
                        "8080",
                        "-o",
                        str(txt_out),
                        "--json-output",
                        str(json_out),
                        "--export-urls",
                        str(urls_out),
                        "--quiet",
                    ],
                ),
                patch("hylianscan.resolve_target", side_effect=resolve_side_effect),
                patch("hylianscan.run_port_scan", return_value=scan_result),
                redirect_stdout(stdout),
            ):
                hylianscan.main()

            doc = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"]["name"], "hylianscan_tcp_multi_scan")
            self.assertEqual(doc["batch"]["targets_scanned"], 1)
            self.assertEqual(doc["batch"]["targets_unresolved"], 1)
            self.assertEqual(urls_out.read_text(encoding="utf-8"), "http://web.example.test:8080\n")
            self.assertIn("Skipping dead.example.test", txt_out.read_text(encoding="utf-8"))

            workspace = Path(directory) / "ws"
            self.assertEqual(resolve_export_urls_path("", workspace), workspace / "live_urls.txt")
            self.assertEqual(save_live_urls(["https://b.test", "https://a.test", "https://b.test"], None),
                             ["https://a.test", "https://b.test"])

    def test_cli_rejects_invalid_new_flag_combinations(self) -> None:
        for bad_argv in (
            ["hylianscan", "example.test", "-iL", "hosts.txt"],
            ["hylianscan", "-iL", "hosts.txt", "--subfinder"],
            ["hylianscan", "example.test", "--wildcard-check"],
            ["hylianscan", "example.test", "--subfinder", "--export-urls"],
        ):
            with self.subTest(argv=bad_argv), patch("sys.argv", bad_argv), redirect_stderr(io.StringIO()):
                try:
                    args = parse_arguments()
                    with self.assertRaises(ValueError):
                        validate_mode(args)
                except SystemExit as exc:
                    self.assertNotEqual(exc.code, 0)


if __name__ == "__main__":
    unittest.main()
