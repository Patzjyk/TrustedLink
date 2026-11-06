"""Signing flow: a link becomes usable only after a valid qualified signature."""
from sqlalchemy import select

from backend.app.models import Link, Signature
from backend.app.services.signed_payload import parse_link_payload
from tests.integration.helpers import SIGNER, create


def start(client, url="https://www.taltech.ee/"):
    response = create(client, url)
    assert response.status_code == 202, response.text
    return response.json()


def status(client, code):
    return client.get(f"/api/v1/links/{code}/signing-status").json()


# ---------- starting the signing ----------

def test_creating_a_link_starts_signing_and_returns_verification_code(client, signature_provider):
    data = start(client)
    assert data["status"] == "pending_signature"
    assert data["verification_code"] == "4321"
    assert data["status_url"] == f"/api/v1/links/{data['short_code']}/signing-status"

    signer, payload, display_text = signature_provider.started[0]
    assert (signer.country, signer.identifier) == ("EE", SIGNER["personal_code"])
    assert display_text == "TrustedLink: www.taltech.ee"
    document = parse_link_payload(payload)
    assert document["short_code"] == data["short_code"]
    assert document["original_url"] == "https://www.taltech.ee/"


def test_pending_link_cannot_be_opened(client, signature_provider):
    signature_provider.outcome = "running"
    code = start(client)["short_code"]

    assert status(client, code)["status"] == "pending_signature"
    assert client.get(f"/{code}").status_code == 410
    assert client.get(f"/{code}/go", follow_redirects=False).status_code == 410
    assert client.get(f"/api/v1/links/{code}").status_code == 409


def test_link_becomes_active_after_valid_signature(client, db):
    code = start(client)["short_code"]
    result = status(client, code)

    assert result["status"] == "active"
    assert result["link"]["signer"] == {"name": "MARI MAASIKAS", "country": "EE"}
    assert client.get(f"/{code}").status_code == 200

    link = db.scalar(select(Link).where(Link.short_code == code))
    signature = db.scalar(select(Signature).where(Signature.link_id == link.id))
    assert signature.provider == "fake"
    assert signature.signature_algorithm == "rsassa-pss"
    assert signature.certificate_level == "QUALIFIED"
    assert signature.certificate_issuer == "TEST Fake Qualified CA"
    assert parse_link_payload(signature.signed_payload.encode())["short_code"] == code
    assert link.signing_session_id is None


def test_status_check_is_idempotent(client, db):
    code = start(client)["short_code"]
    assert status(client, code)["status"] == "active"
    assert status(client, code)["status"] == "active"
    assert len(db.scalars(select(Signature)).all()) == 1


def test_personal_code_is_not_stored_or_returned(client, db):
    code = start(client)["short_code"]
    response_text = client.get(f"/api/v1/links/{code}/signing-status").text
    page = client.get(f"/{code}").text
    signature = db.scalar(select(Signature))

    for text in (response_text, page, signature.signer_name, signature.signed_payload):
        assert SIGNER["personal_code"] not in text


# ---------- failures ----------

def test_refused_signature_fails_the_link(client, signature_provider):
    signature_provider.outcome = "user_refused"
    code = start(client)["short_code"]
    result = status(client, code)
    assert result == {"short_code": code, "status": "signing_failed", "failure_reason": "user_refused", "link": None}
    assert client.get(f"/{code}").status_code == 410


def test_signature_over_different_data_is_rejected(client, signature_provider):
    signature_provider.outcome = "tampered"
    code = start(client)["short_code"]
    result = status(client, code)
    assert result["status"] == "signing_failed"
    assert result["failure_reason"] == "signature_mismatch"


def test_non_qualified_certificate_level_is_rejected(client, signature_provider):
    signature_provider.outcome = "not_qualified"
    code = start(client)["short_code"]
    assert status(client, code)["failure_reason"] == "certificate_not_qualified"


def test_certificate_without_qualified_statements_is_rejected(client, signature_provider):
    signature_provider.outcome = "unqualified_cert"
    code = start(client)["short_code"]
    assert status(client, code)["failure_reason"] == "certificate_not_qualified"


def test_unknown_signer_is_reported(client, signature_provider, db):
    signature_provider.outcome = "start:signer_not_found"
    response = create(client)
    assert response.status_code == 422
    assert response.json()["detail"]["reason"] == "signer_not_found"
    assert db.scalar(select(Link)).status == "signing_failed"


def test_provider_outage_is_reported_as_unavailable(client, signature_provider):
    signature_provider.outcome = "start:provider_unavailable"
    assert create(client).status_code == 503


def test_invalid_signer_input_is_rejected(client):
    for signer in ({"country": "EST", "personal_code": "48010010000"}, {"country": "EE", "personal_code": "1"}):
        response = client.post("/api/v1/links", json={"url": "https://example.com/", "signer": signer})
        assert response.status_code == 422


def test_signing_status_of_unknown_link(client):
    assert client.get("/api/v1/links/Zzzzzzzz/signing-status").status_code == 404
