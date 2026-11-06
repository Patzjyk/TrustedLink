"""Tests of the Smart-ID client with a simulated Smart-ID server (no network)."""
import base64
import hashlib
import json

import httpx2 as httpx
import pytest

from backend.app.integrations.electronic_signature.provider import (
    SignatureProviderError,
    SignerIdentity,
    SignerNotFoundError,
    SigningStatus,
)
from backend.app.integrations.electronic_signature.smart_id import SmartIdProvider

BASE = "https://sid.example/smart-id-rp/v3"
SIGNER = SignerIdentity("EE", "40504040001")


def make_provider(handler):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return SmartIdProvider(BASE, "00000000-0000-4000-8000-000000000000", "DEMO", http_client=client)


def start_ok(request):
    return httpx.Response(200, json={"sessionID": "session-1", "vc": {"type": "numeric4", "value": "1234"}})


# ---------------------------------------------------------------- start_signing

def test_start_signing_sends_digest_of_data_and_returns_verification_code():
    seen = {}

    def handler(request):
        seen["method"], seen["url"] = request.method, str(request.url)
        seen["body"] = json.loads(request.content)
        return start_ok(request)

    session = make_provider(handler).start_signing(SIGNER, b"link data", "TrustedLink: example.com")

    assert session.session_id == "session-1"
    assert session.verification_code == "1234"
    assert seen["method"] == "POST"
    assert seen["url"] == f"{BASE}/signature/notification/etsi/PNOEE-40504040001"
    body = seen["body"]
    assert body["relyingPartyUUID"] == "00000000-0000-4000-8000-000000000000"
    assert body["certificateLevel"] == "QUALIFIED"
    assert body["signatureProtocol"] == "RAW_DIGEST_SIGNATURE"
    params = body["signatureProtocolParameters"]
    assert base64.b64decode(params["digest"]) == hashlib.sha512(b"link data").digest()
    assert params["signatureAlgorithm"] == "rsassa-pss"
    assert params["signatureAlgorithmParameters"] == {"hashAlgorithm": "SHA-512"}
    interactions = json.loads(base64.b64decode(body["interactions"]))
    assert interactions == [{"type": "displayTextAndPIN", "displayText60": "TrustedLink: example.com"}]


def test_display_text_is_limited_to_60_characters():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return start_ok(request)

    make_provider(handler).start_signing(SIGNER, b"x", "A" * 100)
    interactions = json.loads(base64.b64decode(seen["body"]["interactions"]))
    assert len(interactions[0]["displayText60"]) == 60


def test_unknown_person_raises_signer_not_found():
    provider = make_provider(lambda request: httpx.Response(404))
    with pytest.raises(SignerNotFoundError):
        provider.start_signing(SIGNER, b"x", "text")


@pytest.mark.parametrize(
    "status, reason",
    [(471, "no_suitable_account"), (472, "signer_action_required"), (580, "provider_maintenance"), (503, "provider_error")],
)
def test_smart_id_error_codes_are_translated(status, reason):
    provider = make_provider(lambda request: httpx.Response(status))
    with pytest.raises(SignatureProviderError) as error:
        provider.start_signing(SIGNER, b"x", "text")
    assert error.value.reason == reason


def test_network_failure_is_reported():
    def handler(request):
        raise httpx.ConnectError("no route")

    with pytest.raises(SignatureProviderError) as error:
        make_provider(handler).start_signing(SIGNER, b"x", "text")
    assert error.value.reason == "provider_unavailable"


def test_invalid_verification_code_in_response_is_refused():
    provider = make_provider(lambda r: httpx.Response(200, json={"sessionID": "s", "vc": {"type": "numeric4", "value": "12a4"}}))
    with pytest.raises(SignatureProviderError):
        provider.start_signing(SIGNER, b"x", "text")


def test_unsupported_country_is_refused_without_calling_smart_id():
    def handler(request):
        raise AssertionError("Smart-ID must not be called")

    with pytest.raises(SignatureProviderError) as error:
        make_provider(handler).start_signing(SignerIdentity("UA", "1234567890"), b"x", "text")
    assert error.value.reason == "unsupported_country"


@pytest.mark.parametrize("country, identifier", [("EST", "123456"), ("EE", "12"), ("EE", "../../admin")])
def test_invalid_signer_identity_is_refused(country, identifier):
    with pytest.raises(ValueError):
        SignerIdentity(country, identifier)


# ------------------------------------------------------------------- get_result

def test_running_session():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"state": "RUNNING"})

    result = make_provider(handler).get_result("session-1", wait_seconds=5)
    assert result.status == SigningStatus.RUNNING
    assert seen["url"] == f"{BASE}/session/session-1?timeoutMs=5000"


@pytest.mark.parametrize("end_result", ["USER_REFUSED", "TIMEOUT", "WRONG_VC", "DOCUMENT_UNUSABLE", "USER_REFUSED_INTERACTION"])
def test_failed_sessions_report_the_reason(end_result):
    provider = make_provider(lambda r: httpx.Response(200, json={"state": "COMPLETE", "result": {"endResult": end_result}}))
    result = provider.get_result("session-1")
    assert result.status == SigningStatus.FAILED
    assert result.failure_reason == end_result.lower()


def test_completed_session_returns_signature_and_certificate(smart_id_demo):
    provider = make_provider(lambda r: httpx.Response(200, json=smart_id_demo["session_status"]))
    result = provider.get_result("session-1")
    assert result.status == SigningStatus.COMPLETED
    assert result.signature.signature_algorithm == "rsassa-pss"
    assert result.signature.algorithm_parameters["hashAlgorithm"] == "SHA-512"
    assert result.signature.certificate_level == "QUALIFIED"
    assert len(result.signature.signature_value) > 256
    assert result.signature.certificate_der[:1] == b"\x30"  # DER sequence


def test_unknown_session_is_reported_as_failed():
    result = make_provider(lambda r: httpx.Response(404)).get_result("missing")
    assert result.status == SigningStatus.FAILED
    assert result.failure_reason == "session_not_found"


def test_unexpected_protocol_in_response_is_refused(smart_id_demo):
    status = dict(smart_id_demo["session_status"], signatureProtocol="ACSP_V2")
    provider = make_provider(lambda r: httpx.Response(200, json=status))
    with pytest.raises(SignatureProviderError):
        provider.get_result("session-1")


def test_session_id_is_validated_before_use():
    with pytest.raises(ValueError):
        make_provider(start_ok).get_result("../signature/notification")
