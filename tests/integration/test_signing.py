"""Signing flow: a link becomes usable only after a valid qualified signature."""
import hashlib
import json

from sqlalchemy import select

from backend.app.models import Link, Signature
from backend.app.services import jades
from backend.app.services.signed_payload import parse_link_payload
from tests.fakes import signing_key_and_certificate
from tests.integration.helpers import SIGNER, create


def start(client, url="https://www.taltech.ee/"):
    response = create(client, url)
    assert response.status_code == 202, response.text
    return response.json()


def status(client, code):
    return client.get(f"/api/v1/links/{code}/signing-status").json()


# ---------- starting the signing ----------

def test_creating_a_link_starts_certificate_choice(client, signature_provider):
    data = start(client)
    assert data["status"] == "pending_certificate"
    assert data["verification_code"] is None  # known only when the signing session starts
    assert data["status_url"] == f"/api/v1/links/{data['short_code']}/signing-status"
    signer = signature_provider.choices[0]
    assert (signer.country, signer.identifier) == ("EE", SIGNER["personal_code"])
    assert signature_provider.started == []


def test_signer_signs_jades_input_for_chosen_certificate_and_sees_the_url(client, signature_provider):
    signature_provider.outcome = "running"
    code = start(client)["short_code"]
    result = status(client, code)
    assert result["status"] == "pending_signature"
    assert result["verification_code"] == "4321"

    account, data, confirmation, short_text = signature_provider.started[0]
    assert account == "PNOEE-48010010000-FAKE-Q"
    assert confirmation == "Sign short link to:\nhttps://www.taltech.ee/"
    assert short_text == "TrustedLink: www.taltech.ee"

    protected_b64, payload_b64 = data.decode().split(".")
    header = json.loads(jades.b64url_decode(protected_b64))
    _, certificate = signing_key_and_certificate(qualified=True)
    assert header["alg"] == "PS512" and header["crit"] == ["iat"] and isinstance(header["iat"], int)
    assert header["x5t#S256"] == jades.b64url(hashlib.sha256(certificate).digest())
    document = parse_link_payload(jades.b64url_decode(payload_b64))
    assert document["version"] == 2
    assert document["short_code"] == code
    assert document["short_url"].endswith("/" + code)
    assert document["original_url"] == "https://www.taltech.ee/"


def test_long_url_is_shortened_in_the_middle_for_the_device(client, signature_provider):
    signature_provider.outcome = "running"
    url = "https://www.taltech.ee/" + "a" * 300 + "/end-of-path"
    code = start(client, url)["short_code"]
    status(client, code)
    confirmation = signature_provider.started[0][2]
    assert len(confirmation) <= 200
    assert "https://www.taltech.ee/" in confirmation and confirmation.endswith("/end-of-path")


def test_pending_link_cannot_be_opened(client, signature_provider):
    signature_provider.outcome = "running"
    code = start(client)["short_code"]

    assert status(client, code)["status"] == "pending_signature"
    assert client.get(f"/{code}").status_code == 410
    assert client.get(f"/{code}/go", follow_redirects=False).status_code == 410
    assert client.get(f"/api/v1/links/{code}").status_code == 409


def test_link_waiting_for_certificate_cannot_be_opened(client, signature_provider):
    signature_provider.outcome = "running_choice"
    code = start(client)["short_code"]
    assert status(client, code)["status"] == "pending_certificate"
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
    assert signature.signature_format == "jades"
    assert jades.verify(signature.jades).valid
    assert signature.certificate_level == "QUALIFIED"
    assert signature.certificate_issuer == "TEST Fake Qualified CA"
    assert parse_link_payload(signature.signed_payload.encode())["short_code"] == code
    assert link.signing_session_id is None
    assert link.pending_jades_header is None and link.verification_code is None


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
    assert result == {"short_code": code, "status": "signing_failed", "failure_reason": "user_refused",
                      "verification_code": None, "link": None}
    assert client.get(f"/{code}").status_code == 410


def test_refused_certificate_choice_fails_the_link(client, signature_provider):
    signature_provider.outcome = "cert_refused"
    code = start(client)["short_code"]
    result = status(client, code)
    assert result["status"] == "signing_failed"
    assert result["failure_reason"] == "user_refused_cert_choice"
    assert signature_provider.started == []


def test_signature_with_another_certificate_than_chosen_is_rejected(client, signature_provider):
    signature_provider.outcome = "other_cert"
    code = start(client)["short_code"]
    result = status(client, code)
    assert result["status"] == "signing_failed"
    assert result["failure_reason"] == "signature_mismatch"


def test_signing_start_failure_after_certificate_choice(client, signature_provider):
    signature_provider.outcome = "sign:provider_unavailable"
    code = start(client)["short_code"]
    result = status(client, code)
    assert result["status"] == "signing_failed"
    assert result["failure_reason"] == "provider_unavailable"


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
