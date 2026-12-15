"""Read-only database handshake and TLS-upgrade probes (MySQL and PostgreSQL)."""

import socket
from typing import Any

from modules.probes.generic import (
    BANNER_SIZE,
    COLLECTED_RESPONSES,
    COLLECTION_ERRORS,
    MAX_BANNER_SIZE,
    PROBE_DEADLINE,
    clean_banner,
    limit_socket_timeout,
)
from modules.probes.registry import (
    PROBE_METHOD_POSTGRES_SSLREQUEST,
    TRANSPORT_SECURITY_NONE,
)
from modules.probes.starttls import (
    build_starttls_metadata,
    build_starttls_probe_metadata,
    complete_tls_upgrade_probe,
)


POSTGRES_SSL_REQUEST_PAYLOAD = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"


def _mysql_packet_complete(data: bytes) -> bool:
    """Return True once the initial 4-byte MySQL frame header and payload arrive."""
    if len(data) < 4:
        return False
    payload_length = int.from_bytes(data[:3], "little")
    return len(data) >= 4 + payload_length


def decode_mysql_greeting(raw: bytes) -> str | None:
    """Extract factual server version or error text from a MySQL initial packet."""
    if not raw:
        return None
    if len(raw) >= 6:
        payload_length = int.from_bytes(raw[:3], "little")
        payload = raw[4 : 4 + payload_length]
        if payload:
            protocol_version = payload[0]
            if protocol_version == 10 and b"\x00" in payload[1:]:
                end_idx = payload.index(b"\x00", 1)
                version = clean_banner(payload[1:end_idx])
                if version:
                    return f"MySQL protocol v10: {version}"
            if protocol_version == 0xFF and len(payload) > 3:
                message = payload[9:] if payload[3:4] == b"#" and len(payload) > 9 else payload[3:]
                text = clean_banner(message)
                if text:
                    return f"MySQL error: {text}"
    return clean_banner(raw) or None


def grab_mysql_banner(client: socket.socket) -> str | None:
    """Read and decode a MySQL/MariaDB initial handshake greeting."""
    data = bytearray()
    original_timeout = client.gettimeout()
    deadline = PROBE_DEADLINE.get()
    try:
        while len(data) < MAX_BANNER_SIZE:
            limit_socket_timeout(client, deadline)
            chunk = client.recv(min(BANNER_SIZE, MAX_BANNER_SIZE - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if _mysql_packet_complete(bytes(data)):
                break
    except OSError as error:
        errors = COLLECTION_ERRORS.get()
        if errors is not None:
            errors.append(str(error) or type(error).__name__)
    finally:
        try:
            client.settimeout(original_timeout)
        except OSError:
            pass

    responses = COLLECTED_RESPONSES.get()
    if responses is not None and data:
        responses.append(bytes(data))
    return decode_mysql_greeting(bytes(data))


def grab_postgres_ssl_banner(
    client: socket.socket,
    server_hostname: str,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Probe PostgreSQL TLS support via unauthenticated 8-byte SSLRequest."""
    starttls_metadata = build_starttls_metadata(supported=None)
    starttls_metadata["attempted"] = True
    errors = COLLECTION_ERRORS.get()
    responses = COLLECTED_RESPONSES.get()

    try:
        limit_socket_timeout(client)
        client.sendall(POSTGRES_SSL_REQUEST_PAYLOAD)
        limit_socket_timeout(client)
        reply = client.recv(BANNER_SIZE)
    except OSError as error:
        if errors is not None:
            errors.append(str(error) or type(error).__name__)
        starttls_metadata["error"] = str(error) or type(error).__name__
        return (
            None,
            None,
            build_starttls_probe_metadata(
                "postgresql",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_POSTGRES_SSLREQUEST,
                starttls_metadata,
            ),
        )

    if responses is not None and reply:
        responses.append(reply)

    if reply == b"S":
        starttls_metadata["supported"] = True
        starttls_metadata["error"] = None
        return complete_tls_upgrade_probe(
            client,
            server_hostname,
            "postgresql",
            PROBE_METHOD_POSTGRES_SSLREQUEST,
            "PostgreSQL SSLRequest: S (TLS supported)",
            starttls_metadata,
        )

    if reply == b"N":
        starttls_metadata["supported"] = False
        starttls_metadata["error"] = "PostgreSQL server declined SSLRequest (N)."
        return (
            "PostgreSQL SSLRequest: N (TLS disabled)",
            None,
            build_starttls_probe_metadata(
                "postgresql",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_POSTGRES_SSLREQUEST,
                starttls_metadata,
            ),
        )

    if reply:
        starttls_metadata["supported"] = False
        starttls_metadata["error"] = "Unexpected response to PostgreSQL SSLRequest."
        return (
            f"PostgreSQL response: {clean_banner(reply)[:120]}",
            None,
            build_starttls_probe_metadata(
                "postgresql",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_POSTGRES_SSLREQUEST,
                starttls_metadata,
            ),
        )

    return (
        None,
        None,
        build_starttls_probe_metadata(
            "postgresql",
            TRANSPORT_SECURITY_NONE,
            PROBE_METHOD_POSTGRES_SSLREQUEST,
            starttls_metadata,
        ),
    )
