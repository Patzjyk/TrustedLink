"""The exact data that the link creator signs.

The payload is a canonical JSON document: keys are sorted, there is no
whitespace and text is UTF-8 encoded. The same link data therefore always
produces exactly the same bytes, which is required for signature verification.

Timestamps are written in UTC with second precision, e.g. 2026-11-05T09:30:00Z.
"""
import json
from datetime import datetime, timezone

PAYLOAD_SERVICE = "TrustedLink"
PAYLOAD_VERSION = 1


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
) -> bytes:
    """Return the canonical bytes to be signed for a link."""
    document = {
        "service": PAYLOAD_SERVICE,
        "version": PAYLOAD_VERSION,
        "short_code": short_code,
        "original_url": original_url,
        "created_at": _format_time(created_at),
        "expires_at": _format_time(expires_at),
    }
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_link_payload(payload: bytes) -> dict:
    """Decode a payload produced by build_link_payload()."""
    document = json.loads(payload.decode("utf-8"))
    if document.get("service") != PAYLOAD_SERVICE or document.get("version") != PAYLOAD_VERSION:
        raise ValueError("Unknown signed payload format.")
    return document
