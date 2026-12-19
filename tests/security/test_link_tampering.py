"""Link manipulation (thesis 3.3): an attacker with write access to the database
changes a signed link. Every change must be detected when the link is opened,
and the user must not be redirected.
"""
from datetime import timedelta

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from sqlalchemy import select

from backend.app.models import Link, Signature
from tests.integration.helpers import create_active


def load(db, code):
    link = db.scalar(select(Link).where(Link.short_code == code))
    return link, db.scalar(select(Signature).where(Signature.link_id == link.id))


def assert_blocked(client, code, reason):
    page = client.get(f"/{code}")
    assert page.status_code == 200
    assert "cannot be trusted" in page.text
    assert f"/{code}/go" not in page.text  # no "Continue" button
    assert f"Reason code: {reason}" in page.text

    assert client.get(f"/{code}/go", follow_redirects=False).status_code == 409

    data = client.get(f"/api/v1/links/{code}").json()
    assert data["verification"]["signature_valid"] is False
    assert data["verification"]["reason"] == reason
    assert data["signer"] is None


# ---------- untouched link ----------

def test_valid_link_shows_signer_and_can_be_followed(client):
    code = create_active(client)["short_code"]
    page = client.get(f"/{code}").text
    assert "Signed with a qualified electronic signature" in page
    assert "MARI MAASIKAS (EE)" in page
    assert "TEST Fake Qualified CA" in page
    assert "not legally binding" in page  # issued by a TEST CA
    assert f'href="/{code}/go"' in page
    assert client.get(f"/{code}/go", follow_redirects=False).status_code == 302

    verification = client.get(f"/api/v1/links/{code}").json()["verification"]
    assert verification["signature_valid"] is True
    assert verification["qualified"] is True


# ---------- tampering ----------

def test_changed_destination_is_detected(client, db):
    code = create_active(client, url="https://www.swedbank.ee/")["short_code"]
    link, _ = load(db, code)
    link.original_url = "https://www.swedbank-login.example/"
    db.commit()
    assert_blocked(client, code, "link_modified_after_signing")


def test_extended_expiration_is_detected(client, db):
    code = create_active(client, expires_in_days=1)["short_code"]
    link, _ = load(db, code)
    link.expires_at = link.expires_at + timedelta(days=365)
    db.commit()
    assert_blocked(client, code, "link_modified_after_signing")


def test_rewriting_both_link_and_signed_data_is_detected(client, db):
    code = create_active(client, url="https://www.swedbank.ee/")["short_code"]
    link, signature = load(db, code)
    link.original_url = "https://evil.example/"
    signature.signed_payload = signature.signed_payload.replace("https://www.swedbank.ee/", "https://evil.example/")
    db.commit()
    assert_blocked(client, code, "signature_mismatch")


def test_damaged_signature_value_is_detected(client, db):
    code = create_active(client)["short_code"]
    _, signature = load(db, code)
    value = bytearray(signature.signature_value)
    value[10] ^= 0xFF
    signature.signature_value = bytes(value)
    db.commit()
    assert_blocked(client, code, "signature_mismatch")


def test_signer_name_cannot_be_forged_in_the_database(client, db):
    code = create_active(client)["short_code"]
    _, signature = load(db, code)
    signature.signer_name = "Swedbank AS"
    db.commit()

    page = client.get(f"/{code}").text
    assert "Swedbank AS" not in page
    assert "MARI MAASIKAS (EE)" in page  # taken from the signed certificate


def test_lowered_certificate_level_is_detected(client, db):
    code = create_active(client)["short_code"]
    _, signature = load(db, code)
    signature.certificate_level = "ADVANCED"
    db.commit()
    assert_blocked(client, code, "certificate_not_qualified")


def test_link_re_signed_with_attackers_own_certificate_is_detected(client, db):
    """Someone with database access rewrites the link AND re-signs a complete, valid
    JAdES file with a self-made certificate that claims to be qualified. Only the
    EU trusted list check can tell: its issuer is not a granted CA/QC service."""
    from datetime import datetime, timezone
    from backend.app.services import jades
    from tests.fakes import attacker_key_and_certificate

    code = create_active(client, url="https://www.swedbank.ee/")["short_code"]
    link, signature = load(db, code)
    attacker_key, attacker_certificate = attacker_key_and_certificate()
    link.original_url = "https://evil.example/"
    payload = signature.signed_payload.replace("https://www.swedbank.ee/", "https://evil.example/").encode()
    header = jades.protected_header(attacker_certificate, datetime.now(timezone.utc))
    value = attacker_key.sign(jades.signing_input(header, payload),
                              padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64), hashes.SHA512())
    signature.signed_payload = payload.decode()
    signature.signature_value = value
    signature.certificate = attacker_certificate
    signature.jades = jades.dumps(jades.assemble(header, payload, value))
    db.commit()

    assert_blocked(client, code, "untrusted_certificate")


def test_trusted_list_status_at_signing_time_matters(client, db, eu_trusted_lists):
    """A CA whose qualified status was withdrawn before the signing time is not accepted."""
    code = create_active(client)["short_code"]
    _, signature = load(db, code)
    ca_service = eu_trusted_lists.services[0]
    ca_service.statuses.insert(0, ("http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn",
                                   signature.signed_at - timedelta(minutes=1)))
    assert_blocked(client, code, "untrusted_certificate")


# ---------- the self-contained JAdES file itself ----------

def _edit_jades(db, code, change):
    import json
    _, signature = load(db, code)
    document = json.loads(signature.jades)
    change(document)
    signature.jades = json.dumps(document)
    db.commit()


def test_jades_payload_replaced_in_the_database_is_detected(client, db):
    from backend.app.services import jades
    code = create_active(client)["short_code"]

    def change(document):
        payload = jades.b64url_decode(document["payload"]).replace(b"https://www.taltech.ee/", b"https://evil.example/")
        document["payload"] = jades.b64url(payload)

    _edit_jades(db, code, change)
    assert_blocked(client, code, "signature_mismatch")


def test_jades_certificate_swapped_in_header_is_detected(client, db):
    """Replacing x5c without re-signing breaks the protected header."""
    import base64
    import json
    from backend.app.services import jades
    from tests.fakes import other_key_and_certificate
    code = create_active(client)["short_code"]
    _, other_cert = other_key_and_certificate()

    def change(document):
        header = json.loads(jades.b64url_decode(document["protected"]))
        header["x5c"] = [base64.b64encode(other_cert).decode()]
        document["protected"] = jades.b64url(json.dumps(header).encode())

    _edit_jades(db, code, change)
    assert_blocked(client, code, "certificate_reference_mismatch")
