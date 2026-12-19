"""Evidence endpoint + independent verifier (trust minimisation, step 6).

The verifier in tools/verify_link.py does not import TrustedLink code; here it
is fed the evidence returned by the API and deliberately tampered copies.
"""
import base64
import copy
import io
import json
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from backend.app.services import jades
from tests.fakes import PSS_SHA512, _QC_STATEMENTS
from tests.integration.helpers import create, create_active
from tools import verify_link


def run(evidence, **kwargs):
    out = io.StringIO()
    report = verify_link.Report(out)
    verify_link.verify(evidence, report, **kwargs)
    return report, out.getvalue()


def evidence_for(client, **extra):
    code = create_active(client, **extra)["short_code"]
    response = client.get(f"/api/v1/links/{code}/evidence")
    assert response.status_code == 200, response.text
    return code, response.json()


def test_evidence_contains_self_contained_jades(client, db):
    code, evidence = evidence_for(client)
    assert evidence["format"] == "trustedlink-evidence/2"
    payload = json.loads(base64.b64decode(evidence["signed_payload_b64"]))
    assert payload == evidence["signed_payload"]
    assert payload["short_code"] == code and payload["version"] == 2
    assert payload["original_url"] == "https://www.taltech.ee/"
    assert evidence["signature"] is None
    assert jades.b64url_decode(evidence["jades"]["payload"]) == base64.b64decode(evidence["signed_payload_b64"])
    assert evidence["certificate"]["level"] == "QUALIFIED"


def test_jades_file_download(client):
    code = create_active(client)["short_code"]
    response = client.get(f"/api/v1/links/{code}/signature.json")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/jose+json"
    assert f"trustedlink-{code}.jades.json" in response.headers["content-disposition"]
    assert jades.verify(response.text).valid
    assert client.get("/api/v1/links/Zzzzzzzz/signature.json").status_code == 404


def test_evidence_unknown_and_unsigned(client, signature_provider):
    assert client.get("/api/v1/links/Zzzzzzzz/evidence").status_code == 404
    signature_provider.outcome = "running"
    code = create(client).json()["short_code"]
    response = client.get(f"/api/v1/links/{code}/evidence")
    assert response.status_code == 409
    assert response.json()["detail"]["reason"] == "missing_signature"


def test_independent_verifier_accepts_genuine_evidence(client):
    code, evidence = evidence_for(client)
    report, text = run(evidence, expected_code=code, expected_url=evidence["short_url"])
    assert not report.failed, text
    assert "JAdES (PS512) signature is valid" in text
    assert "x5t#S256" in text
    assert "chain NOT checked" in text  # honest about what was not verified
    assert "RFC 3161 time-stamp by TEST Fake Qualified TSA" in text
    assert "signer certificate was not revoked" in text
    assert "valid at the time-stamped signing time" in text


def test_jades_file_alone_is_enough_after_the_service_is_gone(client):
    code = create_active(client)["short_code"]
    document = json.loads(client.get(f"/api/v1/links/{code}/signature.json").text)
    out = io.StringIO()
    report = verify_link.Report(out)
    payload = verify_link.verify_jades_document(document, report, expected_code=code)
    assert not report.failed, out.getvalue()
    assert payload["original_url"] == "https://www.taltech.ee/"


def _forge_payload(evidence, change):
    forged = copy.deepcopy(evidence)
    payload = dict(evidence["signed_payload"])
    change(payload)
    forged["jades"]["payload"] = jades.b64url(verify_link.canonical_json(payload))
    return forged


def test_verifier_detects_changed_destination(client):
    _, evidence = evidence_for(client)
    forged = _forge_payload(evidence, lambda p: p.update(original_url="https://evil.example/"))
    report, text = run(forged)
    assert report.failed and "does NOT match" in text


def test_verifier_detects_evidence_of_another_link(client):
    _, evidence = evidence_for(client)
    report, text = run(evidence, expected_code="Other123")
    assert report.failed and "you asked about" in text


def test_verifier_detects_link_signed_for_another_domain(client):
    """A genuine signature copied to a look-alike shortener domain is detected."""
    code, evidence = evidence_for(client)
    report, text = run(evidence, expected_code=code, expected_url=f"https://link-gov.example/{code}")
    assert report.failed and "other domain" in text


def test_verifier_detects_swapped_certificate_reference(client):
    _, evidence = evidence_for(client)
    forged = copy.deepcopy(evidence)
    header = json.loads(jades.b64url_decode(forged["jades"]["protected"]))
    header["x5t#S256"] = jades.b64url(b"\0" * 32)
    forged["jades"]["protected"] = jades.b64url(json.dumps(header).encode())
    report, text = run(forged)
    assert report.failed and "x5t#S256" in text


def test_verifier_rejects_non_canonical_payload():
    """A v1 (raw) evidence whose bytes are not canonical JSON is rejected."""
    data = json.dumps({"service": "TrustedLink", "version": 1, "short_code": "AbCd1234",
                       "original_url": "https://www.taltech.ee/", "created_at": "2026-12-19T20:00:00Z",
                       "expires_at": None}, indent=1).encode()
    report, text = run({"format": "trustedlink-evidence/1", "short_code": "AbCd1234",
                        "signed_payload_b64": base64.b64encode(data).decode(),
                        "signature": {"algorithm": "rsassa-pss", "parameters": PSS_SHA512, "value_b64": ""},
                        "certificate": {"der_b64": ""}})
    assert report.failed and "not canonical" in text


def test_verifier_with_unrelated_trust_anchor_fails(client):
    """A self-made 'qualified' certificate is rejected once the user supplies real roots."""
    _, evidence = evidence_for(client)
    root_key, root = _ca("Real Root CA")
    report, text = run(evidence, anchors=[root])
    assert report.failed and "no trusted issuer" in text


def test_verifier_follows_chain_to_trust_anchor():
    root_key, root = _ca("Test Root CA")
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SIGNER"),
                                 x509.NameAttribute(NameOID.COUNTRY_NAME, "EE")]))
        .issuer_name(root.subject).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.KeyUsage(False, True, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3"), _QC_STATEMENTS),
                       critical=False)
        .sign(root_key, hashes.SHA256())
    )
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {"service": "TrustedLink", "version": 1, "short_code": "AbCd1234",
               "original_url": "https://www.taltech.ee/", "created_at": stamp, "expires_at": None}
    data = verify_link.canonical_json(payload)
    value = leaf_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64), hashes.SHA512())
    evidence = {
        "format": "trustedlink-evidence/1", "short_code": "AbCd1234", "signed_at": stamp,
        "signed_payload_b64": base64.b64encode(data).decode(),
        "signature": {"algorithm": "rsassa-pss", "parameters": PSS_SHA512, "value_b64": base64.b64encode(value).decode()},
        "certificate": {"der_b64": base64.b64encode(leaf.public_bytes(verify_link.Encoding.DER)).decode()},
    }
    report, text = run(evidence, anchors=[root])
    assert not report.failed, text
    assert "chains to trust anchor" in text


def test_redirect_check_detects_service_lying(monkeypatch):
    payload = {"original_url": "https://www.taltech.ee/"}
    monkeypatch.setattr(verify_link, "http_get", lambda *a, **k: (302, {"Location": "https://evil.example/"}, b""))
    out = io.StringIO()
    report = verify_link.Report(out)
    verify_link.check_redirect("https://link.example", "AbCd1234", payload, report)
    assert report.failed and "but the creator signed" in out.getvalue()

    monkeypatch.setattr(verify_link, "http_get", lambda *a, **k: (302, {"Location": "https://www.taltech.ee/"}, b""))
    report = verify_link.Report(io.StringIO())
    verify_link.check_redirect("https://link.example", "AbCd1234", payload, report)
    assert not report.failed


def test_split_short_url():
    assert verify_link.split_short_url("https://link.gov.ua/AbCd1234") == ("https://link.gov.ua", "AbCd1234")
    assert verify_link.split_short_url("http://127.0.0.1:8000/x/AbCd1234/") == ("http://127.0.0.1:8000/x", "AbCd1234")


def _ca(name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10)).not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert
