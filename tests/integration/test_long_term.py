"""JAdES B-T / B-LT: external time-stamp and embedded certificate status.

These tests show that the proof of WHEN a link was signed and that the
certificate was NOT REVOKED comes from independent trust service providers
(TSA, OCSP responder of the issuing CA) and is carried inside the signature
file, so it can be checked without TrustedLink.
"""
import base64
import io
import json

from cryptography.hazmat.primitives import serialization
from sqlalchemy import select

from backend.app.models import Link, Signature
from backend.app.services import jades, timestamp
from backend.app.services.augmentation import augment
from tests.fake_trust_services import FakeTrustServices, make_token
from tests.fakes import fake_ca
from tests.integration.helpers import create_active
from tools import verify_link


def jades_of(client, code) -> dict:
    return json.loads(client.get(f"/api/v1/links/{code}/signature.json").text)


def verify(document, **kwargs):
    out = io.StringIO()
    report = verify_link.Report(out)
    verify_link.verify_jades_document(document, report, **kwargs)
    return report, out.getvalue()


def test_new_link_reaches_jades_b_lt(client, db, trust_services):
    code = create_active(client)["short_code"]
    document = jades_of(client, code)
    assert jades.level(document) == "B-LT"
    assert client.get(f"/api/v1/links/{code}/evidence").json()["jades_level"] == "B-LT"
    # the TSA time-stamped exactly the JWS signature value
    assert trust_services.timestamped[0] == document["signature"].encode("ascii")
    names = [next(iter(p)) for p in jades.unsigned_properties(document)]
    assert names == ["sigTst", "xVals", "rVals"]
    # the core signature is unchanged and still valid
    assert jades.verify(document).valid
    assert client.get(f"/{code}").status_code == 200


def test_offline_verification_of_b_lt_file_with_eu_style_trust_anchor(client):
    code = create_active(client)["short_code"]
    document = jades_of(client, code)
    report, text = verify(document, expected_code=code, anchors=[fake_ca()[1]])
    assert not report.failed, text
    assert "time proven by the TSA, not by TrustedLink" in text
    assert "signer certificate was not revoked" in text
    assert "chains to trust anchor" in text


def test_tsa_outage_leaves_link_usable_at_b_b_and_can_be_retried(client, db, trust_services):
    trust_services.mode = "tsa_down"
    code = create_active(client)["short_code"]
    assert jades.level(jades_of(client, code)) == "B-B"
    assert client.get(f"/{code}").status_code == 200
    report, text = verify(jades_of(client, code))
    assert not report.failed and "level B-B" in text

    signature = db.scalar(select(Signature))
    assert augment(db, signature, FakeTrustServices()) == "B-LT"
    assert jades.level(jades_of(client, code)) == "B-LT"


def test_ocsp_outage_gives_b_t(client, trust_services):
    trust_services.mode = "ocsp_down"
    code = create_active(client)["short_code"]
    document = jades_of(client, code)
    assert jades.level(document) == "B-T"
    report, text = verify(document)
    assert not report.failed
    assert "revocation status not proven" in text


def test_revoked_certificate_disables_the_link(client, db, trust_services):
    trust_services.mode = "revoked"
    code = create_active(client)["short_code"]
    assert db.scalar(select(Link).where(Link.short_code == code)).is_active is False
    assert client.get(f"/{code}").status_code == 410


def test_time_stamp_of_another_signature_is_detected(client):
    code = create_active(client)["short_code"]
    document = jades_of(client, code)
    forged = jades.add_signature_timestamp(
        {k: v for k, v in document.items() if k != "header"}, make_token(b"some other signature"))
    report, text = verify(forged)
    assert report.failed and "imprint mismatch" in text


def test_time_stamp_with_broken_tsa_signature_is_detected(client):
    code = create_active(client)["short_code"]
    document = jades_of(client, code)
    data = jades.timestamp_input(document)
    token = bytearray(make_token(data))
    token[-5] ^= 0xFF  # inside the TSA's signature value
    forged = jades.add_signature_timestamp({k: v for k, v in document.items() if k != "header"}, bytes(token))
    report, text = verify(forged)
    assert report.failed and "time-stamp token is not valid" in text


def test_service_side_token_verification():
    data = b"signature"
    info = timestamp.verify_token(make_token(data), data)
    assert info.tsa_name == "TEST Fake Qualified TSA"
    try:
        timestamp.verify_token(make_token(b"other"), data)
    except timestamp.TimestampError as error:
        assert error.reason == "timestamp_imprint_mismatch"
    else:
        raise AssertionError("imprint mismatch not detected")


def test_tsa_response_with_wrong_nonce_is_refused():
    from asn1crypto import cms, tsp
    data = b"signature"
    token = cms.ContentInfo.load(make_token(data, nonce=1))
    response = tsp.TimeStampResp({"status": {"status": "granted"}, "time_stamp_token": token}).dump()
    try:
        timestamp.parse_response(response, data, nonce=2)
    except timestamp.TimestampError as error:
        assert error.reason == "timestamp_nonce_mismatch"
    else:
        raise AssertionError("nonce mismatch not detected")
    assert timestamp.parse_response(response, data, nonce=1)


def test_verifier_with_eu_trusted_lists(client, eu_trusted_lists):
    code = create_active(client)["short_code"]
    report, text = verify(jades_of(client, code), trusted_lists=eu_trusted_lists)
    assert not report.failed, text
    assert "is a qualified CA service granted in the EE trusted list" in text
    assert "qualified electronic time stamp (eIDAS Art. 42)" in text


def test_verifier_rejects_issuer_missing_from_trusted_lists(client, eu_trusted_lists):
    code = create_active(client)["short_code"]
    eu_trusted_lists.services[:] = [s for s in eu_trusted_lists.services if s.short_type != "CA/QC"]
    report, text = verify(jades_of(client, code), trusted_lists=eu_trusted_lists)
    assert report.failed and "NOT a qualified CA service" in text
