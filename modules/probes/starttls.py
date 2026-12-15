"""STARTTLS-style text protocol probes."""

import socket
import ssl
from typing import Any

from modules.probes.generic import (
    BANNER_SIZE,
    COLLECTED_RESPONSES,
    COLLECTION_ERRORS,
    MAX_BANNER_SIZE,
    PROBE_DEADLINE,
    grab_banner,
    imap_response_complete,
    limit_socket_timeout,
    merge_banner_parts,
    numeric_response_complete,
    pop3_capabilities_complete,
    send_probe_and_grab_banner,
)
from modules.probes.registry import (
    PROBE_METHOD_FTP_AUTH_TLS,
    PROBE_METHOD_FTP_SYST,
    PROBE_METHOD_IMAP_STARTTLS,
    PROBE_METHOD_LDAP_STARTTLS,
    PROBE_METHOD_POP3_STLS,
    PROBE_METHOD_SMTP_EHLO,
    TRANSPORT_SECURITY_NONE,
    TRANSPORT_SECURITY_STARTTLS,
    build_probe_metadata,
)
from modules.probes.tls import build_tls_context, collect_tls_metadata


SMTP_EHLO_PAYLOAD = b"EHLO hylianscan.local\r\n"
SMTP_STARTTLS_PAYLOAD = b"STARTTLS\r\n"
IMAP_CAPABILITY_PAYLOAD = b"a001 CAPABILITY\r\n"
IMAP_STARTTLS_PAYLOAD = b"a002 STARTTLS\r\n"
POP3_CAPA_PAYLOAD = b"CAPA\r\n"
POP3_STLS_PAYLOAD = b"STLS\r\n"
FTP_AUTH_TLS_PAYLOAD = b"AUTH TLS\r\n"
FTP_SYST_PAYLOAD = b"SYST\r\n"
LDAP_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"
LDAP_STARTTLS_PAYLOAD = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"


def grab_smtp_banner(client: socket.socket) -> str | None:
    """Collect SMTP greeting and advertised capabilities."""
    greeting = grab_banner(client, response_complete=numeric_response_complete)
    ehlo_response = send_probe_and_grab_banner(
        client, SMTP_EHLO_PAYLOAD, response_complete=numeric_response_complete,
    )
    return merge_banner_parts(greeting, ehlo_response)


def smtp_advertises_starttls(ehlo_response: str | None) -> bool:
    """Return True when SMTP capabilities advertise STARTTLS."""
    if not ehlo_response:
        return False

    return "STARTTLS" in ehlo_response.upper()


def smtp_starttls_is_ready(response: str | None) -> bool:
    """Return True when SMTP accepts STARTTLS negotiation."""
    return bool(response and response.startswith("220"))


def build_starttls_metadata(supported: bool | None) -> dict[str, Any]:
    """Build reusable TLS upgrade metadata for plaintext protocols."""
    return {
        "supported": supported,
        "attempted": False,
        "upgraded": False,
        "error": "Capability response incomplete or unavailable." if supported is None else None,
    }


def build_starttls_probe_metadata(
    protocol_name: str,
    transport_security: str,
    method: str,
    starttls: dict[str, Any],
) -> dict[str, Any]:
    """Build probe metadata for STARTTLS-style upgrade attempts."""
    return build_probe_metadata(
        name=protocol_name,
        transport_security=transport_security,
        method=method,
        starttls=starttls,
    )


def complete_tls_upgrade_probe(
    client: socket.socket,
    server_hostname: str,
    protocol_name: str,
    method: str,
    banner: str | None,
    starttls: dict[str, Any],
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Wrap an upgraded plaintext socket and collect TLS metadata."""
    context = build_tls_context()

    try:
        limit_socket_timeout(client)
        with context.wrap_socket(
            client,
            server_hostname=server_hostname,
        ) as tls_client:
            starttls["upgraded"] = True
            return (
                banner,
                collect_tls_metadata(tls_client),
                build_starttls_probe_metadata(
                    protocol_name,
                    TRANSPORT_SECURITY_STARTTLS,
                    method,
                    starttls,
                ),
            )
    except (OSError, ValueError, ssl.SSLError) as error:
        starttls["error"] = str(error)
        return (
            banner,
            None,
            build_starttls_probe_metadata(
                protocol_name,
                TRANSPORT_SECURITY_NONE,
                method,
                starttls,
            ),
        )


def _supported_if_complete(response: str | None, complete: bool, supported: bool) -> bool | None:
    """Keep an unknown capability distinct from an explicit negative advertisement."""
    if not response or not complete:
        return None
    return supported


def grab_smtp_starttls_banner(
    client: socket.socket,
    server_hostname: str,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Collect SMTP evidence and upgrade to TLS when STARTTLS is available."""
    greeting = grab_banner(client, response_complete=numeric_response_complete)
    ehlo_response = send_probe_and_grab_banner(
        client, SMTP_EHLO_PAYLOAD, response_complete=numeric_response_complete,
    )
    plain_banner = merge_banner_parts(greeting, ehlo_response)
    starttls_metadata = build_starttls_metadata(
        supported=_supported_if_complete(
            ehlo_response,
            numeric_response_complete((ehlo_response or "").encode()),
            smtp_advertises_starttls(ehlo_response),
        )
    )

    if not starttls_metadata["supported"]:
        return (
            plain_banner,
            None,
            build_starttls_probe_metadata(
                "smtp",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_SMTP_EHLO,
                starttls_metadata,
            ),
        )

    starttls_metadata["attempted"] = True
    starttls_response = send_probe_and_grab_banner(
        client, SMTP_STARTTLS_PAYLOAD, response_complete=numeric_response_complete,
    )
    starttls_banner = merge_banner_parts(plain_banner, starttls_response)

    if not smtp_starttls_is_ready(starttls_response):
        starttls_metadata["error"] = (
            "STARTTLS was advertised but the server did not return a 220 ready response."
        )
        return (
            starttls_banner,
            None,
            build_starttls_probe_metadata(
                "smtp",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_SMTP_EHLO,
                starttls_metadata,
            ),
        )

    return complete_tls_upgrade_probe(
        client,
        server_hostname,
        "smtp",
        PROBE_METHOD_SMTP_EHLO,
        starttls_banner,
        starttls_metadata,
    )


def response_contains_token(response: str | None, token: str) -> bool:
    """Return True when a compact protocol response contains a standalone token."""
    if not response:
        return False

    normalized_response = f" {' '.join(response.upper().split())} "
    normalized_token = f" {token.upper()} "
    return normalized_token in normalized_response


def imap_advertises_starttls(capability_response: str | None) -> bool:
    """Return True when IMAP capabilities advertise STARTTLS."""
    return response_contains_token(capability_response, "STARTTLS")


def imap_starttls_is_ready(response: str | None) -> bool:
    """Return True when IMAP accepts STARTTLS negotiation."""
    if not response:
        return False

    normalized_response = " ".join(response.upper().split())
    return normalized_response.startswith("A002 OK") or " A002 OK " in f" {normalized_response} "


def pop3_advertises_stls(capability_response: str | None) -> bool:
    """Return True when POP3 capabilities advertise STLS."""
    return response_contains_token(capability_response, "STLS")


def pop3_stls_is_ready(response: str | None) -> bool:
    """Return True when POP3 accepts STLS negotiation."""
    return bool(response and response.upper().startswith("+OK"))


def ftp_auth_tls_is_ready(response: str | None) -> bool:
    """Return True when FTP accepts AUTH TLS negotiation."""
    return bool(response and response[:1] == "2")


def grab_imap_starttls_banner(
    client: socket.socket,
    server_hostname: str,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Collect IMAP capabilities and upgrade to TLS when STARTTLS is available."""
    greeting = grab_banner(client, end_marker=b"\n")
    capability_response = send_probe_and_grab_banner(
        client, IMAP_CAPABILITY_PAYLOAD,
        response_complete=lambda data: imap_response_complete(data, b"a001"),
    )
    plain_banner = merge_banner_parts(greeting, capability_response)
    starttls_metadata = build_starttls_metadata(
        supported=_supported_if_complete(
            capability_response,
            imap_response_complete((capability_response or "").encode(), b"a001"),
            imap_advertises_starttls(capability_response),
        )
    )

    if not starttls_metadata["supported"]:
        return (
            plain_banner,
            None,
            build_starttls_probe_metadata(
                "imap",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_IMAP_STARTTLS,
                starttls_metadata,
            ),
        )

    starttls_metadata["attempted"] = True
    starttls_response = send_probe_and_grab_banner(
        client, IMAP_STARTTLS_PAYLOAD,
        response_complete=lambda data: imap_response_complete(data, b"a002"),
    )
    starttls_banner = merge_banner_parts(plain_banner, starttls_response)

    if not imap_starttls_is_ready(starttls_response):
        starttls_metadata["error"] = (
            "STARTTLS was advertised but the server did not return a tagged OK response."
        )
        return (
            starttls_banner,
            None,
            build_starttls_probe_metadata(
                "imap",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_IMAP_STARTTLS,
                starttls_metadata,
            ),
        )

    return complete_tls_upgrade_probe(
        client,
        server_hostname,
        "imap",
        PROBE_METHOD_IMAP_STARTTLS,
        starttls_banner,
        starttls_metadata,
    )


def grab_pop3_stls_banner(
    client: socket.socket,
    server_hostname: str,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Collect POP3 capabilities and upgrade to TLS when STLS is available."""
    greeting = grab_banner(client, end_marker=b"\n")
    capability_response = send_probe_and_grab_banner(
        client, POP3_CAPA_PAYLOAD, response_complete=pop3_capabilities_complete,
    )
    plain_banner = merge_banner_parts(greeting, capability_response)
    starttls_metadata = build_starttls_metadata(
        supported=_supported_if_complete(
            capability_response,
            pop3_capabilities_complete((capability_response or "").encode()),
            pop3_advertises_stls(capability_response),
        )
    )

    if not starttls_metadata["supported"]:
        return (
            plain_banner,
            None,
            build_starttls_probe_metadata(
                "pop3",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_POP3_STLS,
                starttls_metadata,
            ),
        )

    starttls_metadata["attempted"] = True
    stls_response = send_probe_and_grab_banner(client, POP3_STLS_PAYLOAD, end_marker=b"\n")
    stls_banner = merge_banner_parts(plain_banner, stls_response)

    if not pop3_stls_is_ready(stls_response):
        starttls_metadata["error"] = (
            "STLS was advertised but the server did not return a +OK response."
        )
        return (
            stls_banner,
            None,
            build_starttls_probe_metadata(
                "pop3",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_POP3_STLS,
                starttls_metadata,
            ),
        )

    return complete_tls_upgrade_probe(
        client,
        server_hostname,
        "pop3",
        PROBE_METHOD_POP3_STLS,
        stls_banner,
        starttls_metadata,
    )


def grab_ftp_auth_tls_banner(
    client: socket.socket,
    server_hostname: str,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Collect FTP greeting and upgrade to TLS when AUTH TLS is accepted."""
    greeting = grab_banner(client, response_complete=numeric_response_complete)
    starttls_metadata = build_starttls_metadata(supported=False)
    starttls_metadata["attempted"] = True
    auth_tls_response = send_probe_and_grab_banner(
        client, FTP_AUTH_TLS_PAYLOAD, response_complete=numeric_response_complete,
    )
    starttls_metadata["supported"] = ftp_auth_tls_is_ready(auth_tls_response)
    auth_tls_banner = merge_banner_parts(greeting, auth_tls_response)

    if not starttls_metadata["supported"]:
        starttls_metadata["error"] = (
            "AUTH TLS was not accepted by the FTP service."
        )
        system_response = send_probe_and_grab_banner(
            client, FTP_SYST_PAYLOAD, response_complete=numeric_response_complete,
        )
        plain_banner = merge_banner_parts(auth_tls_banner, system_response)
        return (
            plain_banner,
            None,
            build_starttls_probe_metadata(
                "ftp",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_FTP_AUTH_TLS,
                starttls_metadata,
            ),
        )

    return complete_tls_upgrade_probe(
        client,
        server_hostname,
        "ftp",
        PROBE_METHOD_FTP_AUTH_TLS,
        auth_tls_banner,
        starttls_metadata,
    )


def grab_ftp_banner(client: socket.socket) -> str | None:
    """Collect FTP greeting and basic system metadata."""
    greeting = grab_banner(client, response_complete=numeric_response_complete)
    system_response = send_probe_and_grab_banner(
        client, FTP_SYST_PAYLOAD, response_complete=numeric_response_complete,
    )
    return merge_banner_parts(greeting, system_response)


def _read_ber_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """Decode an ASN.1 BER definite length at offset -> (length, next_offset)."""
    if offset >= len(data):
        return None
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    octet_count = first & 0x7F
    if octet_count == 0 or octet_count > 4 or offset + 1 + octet_count > len(data):
        return None
    return int.from_bytes(data[offset + 1 : offset + 1 + octet_count], "big"), offset + 1 + octet_count


def _ber_message_complete(data: bytes) -> bool:
    """Return True when a complete BER LDAPMessage (or non-LDAP byte) is buffered."""
    if not data:
        return False
    if data[0] != 0x30:
        return True
    parsed = _read_ber_length(data, 1)
    if parsed is None:
        return len(data) > 6
    body_len, next_offset = parsed
    return len(data) >= next_offset + body_len


def parse_ldap_extended_response_code(data: bytes) -> int | None:
    """Extract the LDAPResult resultCode from an ExtendedResponse (tag 0x78)."""
    if not data or data[0] != 0x30:
        return None
    outer = _read_ber_length(data, 1)
    if outer is None:
        return None
    outer_len, pos = outer
    end = min(len(data), pos + outer_len)
    if pos >= end or data[pos] != 0x02:
        return None
    msg_id = _read_ber_length(data, pos + 1)
    if msg_id is None:
        return None
    msg_id_len, pos = msg_id
    pos += msg_id_len
    if pos >= end or data[pos] != 0x78:
        return None
    ext_resp = _read_ber_length(data, pos + 1)
    if ext_resp is None:
        return None
    _ext_len, pos = ext_resp
    if pos >= end or data[pos] != 0x0A:
        return None
    code_hdr = _read_ber_length(data, pos + 1)
    if code_hdr is None:
        return None
    code_len, pos = code_hdr
    if code_len < 1 or pos + code_len > end:
        return None
    return int.from_bytes(data[pos : pos + code_len], "big", signed=False)


def grab_ldap_starttls_banner(
    client: socket.socket,
    server_hostname: str,
) -> tuple[str | None, dict[str, Any] | None, dict[str, Any]]:
    """Send an LDAPv3 StartTLS ExtendedRequest and upgrade on resultCode 0."""
    starttls_metadata = build_starttls_metadata(supported=None)
    starttls_metadata["attempted"] = True
    data = bytearray()
    original_timeout = client.gettimeout()
    deadline = PROBE_DEADLINE.get()
    errors = COLLECTION_ERRORS.get()
    responses = COLLECTED_RESPONSES.get()

    try:
        limit_socket_timeout(client, deadline)
        client.sendall(LDAP_STARTTLS_PAYLOAD)
        while len(data) < MAX_BANNER_SIZE:
            limit_socket_timeout(client, deadline)
            chunk = client.recv(min(BANNER_SIZE, MAX_BANNER_SIZE - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if _ber_message_complete(bytes(data)):
                break
    except OSError as error:
        if errors is not None:
            errors.append(str(error) or type(error).__name__)
        starttls_metadata["error"] = str(error) or type(error).__name__
    finally:
        try:
            client.settimeout(original_timeout)
        except OSError:
            pass

    raw = bytes(data)
    if responses is not None and raw:
        responses.append(raw)

    result_code = parse_ldap_extended_response_code(raw)
    if result_code == 0:
        starttls_metadata["supported"] = True
        starttls_metadata["error"] = None
        return complete_tls_upgrade_probe(
            client,
            server_hostname,
            "ldap",
            PROBE_METHOD_LDAP_STARTTLS,
            "LDAPv3 StartTLS: ready (resultCode=0)",
            starttls_metadata,
        )

    if result_code is not None:
        starttls_metadata["supported"] = False
        starttls_metadata["error"] = f"LDAP StartTLS rejected with resultCode={result_code}."
        return (
            f"LDAPv3 StartTLS: rejected (resultCode={result_code})",
            None,
            build_starttls_probe_metadata(
                "ldap",
                TRANSPORT_SECURITY_NONE,
                PROBE_METHOD_LDAP_STARTTLS,
                starttls_metadata,
            ),
        )

    return (
        None,
        None,
        build_starttls_probe_metadata(
            "ldap",
            TRANSPORT_SECURITY_NONE,
            PROBE_METHOD_LDAP_STARTTLS,
            starttls_metadata,
        ),
    )
