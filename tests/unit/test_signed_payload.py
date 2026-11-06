from datetime import datetime, timedelta, timezone

import pytest

from backend.app.services.signed_payload import build_link_payload, parse_link_payload

CREATED = datetime(2026, 11, 4, 19, 30, 15, 123456, tzinfo=timezone.utc)


def test_payload_is_canonical_json():
    payload = build_link_payload("aB3dE9xQ", "https://www.taltech.ee/", CREATED, None)
    assert payload == (
        b'{"created_at":"2026-11-04T19:30:15Z","expires_at":null,'
        b'"original_url":"https://www.taltech.ee/","service":"TrustedLink",'
        b'"short_code":"aB3dE9xQ","version":1}'
    )


def test_same_data_gives_same_bytes_regardless_of_timezone():
    kyiv = timezone(timedelta(hours=2))
    a = build_link_payload("abcdef12", "https://example.com/", CREATED, None)
    b = build_link_payload("abcdef12", "https://example.com/", CREATED.astimezone(kyiv), None)
    assert a == b


def test_any_change_of_the_url_changes_the_payload():
    a = build_link_payload("abcdef12", "https://example.com/a", CREATED, None)
    b = build_link_payload("abcdef12", "https://example.com/b", CREATED, None)
    assert a != b


def test_expiration_is_included():
    payload = build_link_payload("abcdef12", "https://example.com/", CREATED, CREATED + timedelta(days=7))
    assert parse_link_payload(payload)["expires_at"] == "2026-11-11T19:30:15Z"


def test_naive_timestamps_are_refused():
    with pytest.raises(ValueError):
        build_link_payload("abcdef12", "https://example.com/", datetime(2026, 11, 4), None)


def test_unknown_payload_format_is_refused():
    with pytest.raises(ValueError):
        parse_link_payload(b'{"service":"Other","version":1}')
