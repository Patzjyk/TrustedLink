"""Tests against the real Smart-ID DEMO environment of SK ID Solutions.

They need internet access and are skipped by default. Run them with:

    pytest -m live

The test accounts below are documented by SK ID Solutions and answer
automatically, without a phone.
"""
from datetime import datetime, timezone

import pytest

from backend.app.integrations.electronic_signature import get_signature_provider
from backend.app.integrations.electronic_signature.provider import SignerIdentity, SigningStatus
from backend.app.services.certificate_service import check_certificate, extract_signer
from backend.app.services import jades

pytestmark = pytest.mark.live

ACCOUNT_OK = SignerIdentity("EE", "40504040001")
ACCOUNT_USER_REFUSED = SignerIdentity("EE", "30403039917")


def _choose(provider, signer):
    choice = provider.get_certificate_choice(provider.start_certificate_choice(signer), wait_seconds=30)
    assert choice.status == SigningStatus.COMPLETED, choice
    return choice


def test_full_jades_signing_round_trip():
    """Certificate choice -> JAdES signing input -> PS512 signature that verifies as JAdES."""
    provider = get_signature_provider()
    choice = _choose(provider, ACCOUNT_OK)
    assert choice.certificate_level == "QUALIFIED"
    assert check_certificate(choice.certificate_der).valid

    header = jades.protected_header(choice.certificate_der, datetime.now(timezone.utc))
    payload = b'{"test":"TrustedLink live test"}'
    session = provider.start_signing(choice.account, jades.signing_input(header, payload),
                                     "Sign short link to:\nhttps://www.taltech.ee/", "TrustedLink live test")
    assert len(session.verification_code) == 4

    result = provider.get_result(session.session_id, wait_seconds=30)
    assert result.status == SigningStatus.COMPLETED
    assert result.signature.certificate_der == choice.certificate_der
    verification = jades.verify(jades.assemble(header, payload, result.signature.signature_value))
    assert verification.valid, verification
    assert extract_signer(result.signature.certificate_der).country == "EE"


def test_user_refusal_is_reported():
    provider = get_signature_provider()
    choice = _choose(provider, ACCOUNT_USER_REFUSED)
    session = provider.start_signing(choice.account, b"data", "TrustedLink live test", "TrustedLink live test")
    result = provider.get_result(session.session_id, wait_seconds=30)
    assert result.status == SigningStatus.FAILED
    assert result.failure_reason.startswith("user_refused")
