"""Tests against the real Smart-ID DEMO environment of SK ID Solutions.

They need internet access and are skipped by default. Run them with:

    pytest -m live

The test accounts below are documented by SK ID Solutions and answer
automatically, without a phone.
"""
import pytest

from backend.app.integrations.electronic_signature import get_signature_provider
from backend.app.integrations.electronic_signature.provider import SignerIdentity, SigningStatus
from backend.app.services.certificate_service import check_certificate, extract_signer
from backend.app.services.signature_service import verify_signature

pytestmark = pytest.mark.live

ACCOUNT_OK = SignerIdentity("EE", "40504040001")
ACCOUNT_USER_REFUSED = SignerIdentity("EE", "30403039917")


def test_full_signing_round_trip():
    provider = get_signature_provider()
    data = b'{"test":"TrustedLink live test"}'

    session = provider.start_signing(ACCOUNT_OK, data, "TrustedLink live test")
    assert len(session.verification_code) == 4

    result = provider.get_result(session.session_id, wait_seconds=30)
    assert result.status == SigningStatus.COMPLETED
    assert verify_signature(data, result.signature).valid
    assert check_certificate(result.signature.certificate_der).valid
    assert extract_signer(result.signature.certificate_der).country == "EE"


def test_user_refusal_is_reported():
    provider = get_signature_provider()
    session = provider.start_signing(ACCOUNT_USER_REFUSED, b"data", "TrustedLink live test")
    result = provider.get_result(session.session_id, wait_seconds=30)
    assert result.status == SigningStatus.FAILED
    assert result.failure_reason == "user_refused"
