"""The exact data that the link creator signs.

The payload is a canonical JSON document: keys are sorted, there is no
whitespace and text is UTF-8 encoded. The same link data therefore always
produces exactly the same bytes, which is required for signature verification.

Timestamps are written in UTC with second precision, e.g. 2026-11-05T09:30:00Z.
"""
import json
from datetime import datetime, timezone

PAYLOAD_SERVICE = "TrustedLink"
PAYLOAD_VERSION = 2  # version used for new links
SUPPORTED_VERSIONS = {1, 2}
# Version 1: raw RSASSA-PSS signature over this JSON (links created before JAdES).
# Version 2: the JSON is the payload of a JAdES signature and additionally
#            contains the full short URL, which binds the signature to the
#            domain on which the link is published.


def _format_time(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise ValueError("Timestamps in the signed payload must be timezone-aware.")
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_link_payload(
    short_code: str,
    original_url: str,
    created_at: datetime,
    expires_at: datetime | None,
    version: int = 1,
    short_url: str | None = None,
) -> bytes:
    """Return the canonical bytes to be signed for a link."""
    if version not in SUPPORTED_VERSIONS:
        raise ValueError("Unsupported payload version.")
    document = {
        "service": PAYLOAD_SERVICE,
        "version": version,
        "short_code": short_code,
        "original_url": original_url,
        "created_at": _format_time(created_at),
        "expires_at": _format_time(expires_at),
    }
    if version >= 2:
        if not short_url:
            raise ValueError("Payload version 2 requires the short URL.")
        document["short_url"] = short_url
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_link_payload(payload: bytes) -> dict:
    """Decode a payload produced by build_link_payload()."""
    document = json.loads(payload.decode("utf-8"))
    if document.get("service") != PAYLOAD_SERVICE or document.get("version") not in SUPPORTED_VERSIONS:
        raise ValueError("Unknown signed payload format.")
    return document
