"""HTML templates: content and automatic escaping (XSS protection)."""
from datetime import datetime, timezone

from backend.app.services.link_verification import LinkVerification
from backend.app.templates.pages import not_found_page, preview_page, unavailable_page

VALID = LinkVerification(
    valid=True,
    signer_name="MARI MAASIKAS",
    signer_country="EE",
    signed_at=datetime(2026, 11, 6, 15, 39, tzinfo=timezone.utc),
    provider="smart_id",
    certificate_issuer="TEST of SK ID Solutions EID-Q 2024E",
    qualified=True,
    test_certificate=True,
)


def test_valid_preview_shows_signer_and_continue_button():
    page = preview_page("aB3dE9xQ", "https://www.taltech.ee/oppimine", VALID)
    assert "<title>Link preview – TrustedLink</title>" in page
    assert "MARI MAASIKAS (EE)" in page
    assert "Signature received" in page and "2026-11-06 15:39 UTC" in page
    assert "Smart-ID" in page
    assert "not legally binding" in page
    assert 'href="/aB3dE9xQ/go"' in page


def test_invalid_preview_has_no_continue_button():
    page = preview_page("aB3dE9xQ", "https://evil.example/", LinkVerification(False, "link_modified_after_signing"))
    assert "cannot be trusted" in page
    assert "Reason code: link_modified_after_signing" in page
    assert "/go" not in page


def test_all_inserted_values_are_escaped():
    evil = '<script>alert(1)</script>'
    verification = LinkVerification(**{**VALID.__dict__, "signer_name": evil, "certificate_issuer": evil})
    page = preview_page("aB3dE9xQ", 'https://example.com/?q="><script>alert(1)</script>', verification)
    assert "<script>" not in page
    assert page.count("&lt;script&gt;") == 3


def test_message_pages():
    assert "Link not found" in not_found_page()
    assert "expired" in unavailable_page("expired")
    assert "not available" in unavailable_page("something_else")
