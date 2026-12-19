"""HTTP client for the TSA and OCSP responder, with simulated servers (no network)."""
import httpx2 as httpx
import pytest
from asn1crypto import cms, tsp
from cryptography.hazmat.primitives import serialization

from backend.app.integrations.trust_services import TrustServices
from backend.app.services import revocation, timestamp
from tests.fake_trust_services import make_ocsp, make_token
from tests.fakes import FAKE_CA_ISSUERS_URL, FAKE_OCSP_URL, fake_ca, signing_key_and_certificate

TSA = "http://tsa.example/tsa"
DER = serialization.Encoding.DER


def services(handler):
    return TrustServices(TSA, http_client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_timestamp_request_and_response():
    def handler(request):
        assert str(request.url) == TSA
        assert request.headers["content-type"] == "application/timestamp-query"
        req = tsp.TimeStampReq.load(request.content)
        assert req["cert_req"].native is True
        token = cms.ContentInfo.load(make_token(b"data", nonce=req["nonce"].native))
        return httpx.Response(200, content=tsp.TimeStampResp({"status": {"status": "granted"},
                                                               "time_stamp_token": token}).dump())

    token = services(handler).timestamp(b"data")
    assert timestamp.verify_token(token, b"data").tsa_name == "TEST Fake Qualified TSA"


def test_rejected_timestamp():
    def handler(request):
        # TimeStampResp ::= SEQUENCE { status PKIStatusInfo { status INTEGER 2 (rejection) } }
        return httpx.Response(200, content=bytes.fromhex("3005" "3003" "020102"))

    with pytest.raises(timestamp.TimestampError) as error:
        services(handler).timestamp(b"data")
    assert error.value.reason == "timestamp_rejected"


def test_tsa_unreachable():
    def handler(request):
        raise httpx.ConnectError("down")

    with pytest.raises(timestamp.TimestampError) as error:
        services(handler).timestamp(b"data")
    assert error.value.reason == "trust_service_unavailable"


def test_issuer_and_ocsp_are_taken_from_the_certificate_aia():
    _, certificate = signing_key_and_certificate(qualified=True)
    ca_der = fake_ca()[1].public_bytes(DER)
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if str(request.url) == FAKE_CA_ISSUERS_URL:
            return httpx.Response(200, content=ca_der)
        assert request.headers["content-type"] == "application/ocsp-request"
        return httpx.Response(200, content=make_ocsp(certificate))

    client = services(handler)
    issuer = client.issuer_certificate(certificate)
    assert issuer == ca_der
    assert revocation.verify_response(client.ocsp(certificate, issuer), certificate, issuer).status == "good"
    assert seen == [FAKE_CA_ISSUERS_URL, FAKE_OCSP_URL]


def test_revoked_certificate_is_reported():
    _, certificate = signing_key_and_certificate(qualified=True)
    ca_der = fake_ca()[1].public_bytes(DER)
    client = services(lambda request: httpx.Response(200, content=make_ocsp(certificate, "revoked")))
    with pytest.raises(revocation.RevocationError) as error:
        client.ocsp(certificate, ca_der)
    assert error.value.reason == "certificate_revoked"


def test_ocsp_response_for_another_certificate_is_refused():
    _, certificate = signing_key_and_certificate(qualified=True)
    _, other = signing_key_and_certificate(True, "attacker")
    ca_der = fake_ca()[1].public_bytes(DER)
    with pytest.raises(revocation.RevocationError):
        revocation.verify_response(make_ocsp(other), certificate, ca_der)
