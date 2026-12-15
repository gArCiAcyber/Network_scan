"""Pure standard-library NTLMSSP Type-1 probe and Type-2 Challenge info-leak decoder."""

from __future__ import annotations

import base64
import binascii
import re
import struct
from typing import Any


# Minimal NTLMSSP_NEGOTIATE (Type 1) requesting Unicode + TargetInfo + Version
NTLM_NEGOTIATE_BASE64 = "TlRMTVNTUAABAAAAB4IIAAAAAAAAAAAAAAAAAAAAAAA="

_AV_PAIR_NAMES = {
    1: "nb_computer_name",
    2: "nb_domain_name",
    3: "dns_computer_name",
    4: "dns_domain_name",
    5: "dns_tree_name",
}


def decode_ntlm_challenge(raw_token: bytes) -> dict[str, Any] | None:
    """Unpack an NTLMSSP Type-2 Challenge message into read-only target metadata."""
    if len(raw_token) < 32 or raw_token[:8] != b"NTLMSSP\x00":
        return None
    msg_type = struct.unpack_from("<I", raw_token, 8)[0]
    if msg_type != 2:
        return None

    target_len, _target_max, target_offset = struct.unpack_from("<HHI", raw_token, 12)
    flags = struct.unpack_from("<I", raw_token, 20)[0]
    unicode_text = bool(flags & 0x00000001)
    encoding = "utf-16-le" if unicode_text else "latin-1"

    info: dict[str, Any] = {}
    if target_len and target_offset + target_len <= len(raw_token):
        target_name = raw_token[target_offset : target_offset + target_len].decode(
            encoding, errors="replace"
        ).strip("\x00")
        if target_name:
            info["target_name"] = target_name

    # TargetInfo security buffer sits at offset 40 when NegotiateTargetInfo (0x00800000) is set
    if len(raw_token) >= 48:
        info_len, _info_max, info_offset = struct.unpack_from("<HHI", raw_token, 40)
        if info_len >= 4 and info_offset + info_len <= len(raw_token):
            pos = info_offset
            end = info_offset + info_len
            while pos + 4 <= end:
                av_id, av_len = struct.unpack_from("<HH", raw_token, pos)
                pos += 4
                if av_id == 0 or pos + av_len > end:
                    break
                field_name = _AV_PAIR_NAMES.get(av_id)
                if field_name and av_len:
                    decoded = raw_token[pos : pos + av_len].decode("utf-16-le", errors="replace").strip("\x00")
                    if decoded:
                        info[field_name] = decoded
                pos += av_len

    # Optional 8-byte OS Version structure at offset 48 when NegotiateVersion (0x02000000) is set
    if (flags & 0x02000000) and len(raw_token) >= 56:
        major, minor, build = struct.unpack_from("<BBH", raw_token, 48)
        if major:
            info["os_version"] = f"{major}.{minor}.{build}"

    return info or None


def decode_ntlm_challenge_base64(token_b64: str) -> dict[str, Any] | None:
    """Decode a Base64 NTLMSSP Type-2 token from HTTP WWW-Authenticate or protocol headers."""
    cleaned = token_b64.strip()
    if not cleaned:
        return None
    try:
        raw = base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError):
        return None
    return decode_ntlm_challenge(raw)


def http_advertises_ntlm(banner: str | None) -> bool:
    """Return True when an HTTP response offers NTLM authentication without a token yet."""
    if not banner:
        return False
    for line in banner.replace("\r\n", "\n").split("\n"):
        if not line:
            break
        if line.lower().startswith(("www-authenticate:", "proxy-authenticate:")):
            value = line.split(":", 1)[1].strip()
            if re.search(r"\bNTLM\b", value, flags=re.IGNORECASE) and not re.search(
                r"\bNTLM\s+[A-Za-z0-9+/=]{16,}", value, flags=re.IGNORECASE
            ):
                return True
    return False


def extract_ntlm_info_from_http(banner: str | None) -> dict[str, Any] | None:
    """Extract decoded NTLM Type-2 Challenge fields from HTTP Authenticate headers."""
    if not banner:
        return None
    for line in banner.replace("\r\n", "\n").split("\n"):
        if not line:
            break
        if line.lower().startswith(("www-authenticate:", "proxy-authenticate:")):
            match = re.search(r"\bNTLM\s+([A-Za-z0-9+/=]{16,})", line, flags=re.IGNORECASE)
            if match:
                decoded = decode_ntlm_challenge_base64(match.group(1))
                if decoded:
                    return decoded
    return None
