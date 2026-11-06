import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from backend.app.integrations.electronic_signature.provider import SignatureData
from backend.app.services.certificate_service import check_certificate, extract_signer
from backend.app.services.signature_service import verify_signature

NOW = datetime.now(timezone.utc)
PSS_SHA512 = {
    "hashAlgorithm": "SHA-512",
    "maskGenAlgorithm": {"algorithm": "id-mgf1", "parameters": {"hashAlgorithm": "SHA-512"}},
    "saltLength": 64,
    "trailerField": "0xbc",
}


# ------------------------------------------------------------ helpers

def demo_signature(fixture) -> tuple[bytes, SignatureData]:
    status = fixture["session_status"]
    data = fixture["signed_data"].encode("utf-8")
    return data, SignatureData(
        signature_value=base64.b64decode(status["signature"]["value"]),
        signature_algorithm=status["signature"]["signatureAlgorithm"],
        algorithm_parameters=status["signature"]["signatureAlgorithmParameters"],
        certificate_der=base64.b64decode(status["cert"]["value"]),
        certificate_level=status["cert"]["certificateLevel"],
    )


def make_certificate(key, not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=365), signing=True):
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "EE"),
        x509.NameAttribute(NameOID.GIVEN_NAME, "Mari"),
        x509.NameAttribute(NameOID.SURNAME, "Maasikas"),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, "PNOEE-48010010000"),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.KeyUsage(
            digital_signature=not signing, content_commitment=signing, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
    )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def sign(key, data: bytes, salt_length=64) -> bytes:
    return key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=salt_length), hashes.SHA512())


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# ------------------------------------------------ real Smart-ID DEMO signature

def test_real_smart_id_signature_is_valid(smart_id_demo):
    data, signature = demo_signature(smart_id_demo)
    assert verify_signature(data, signature).valid


def test_changed_url_breaks_real_smart_id_signature(smart_id_demo):
    data, signature = demo_signature(smart_id_demo)
    tampered = data.replace(b"https://www.taltech.ee/", b"https://www.ta1tech.ee/")
    result = verify_signature(tampered, signature)
    assert not result.valid
    assert result.reason == "signature_mismatch"


def test_real_smart_id_certificate(smart_id_demo):
    _, signature = demo_signature(smart_id_demo)
    check = check_certificate(signature.certificate_der)
    assert check.valid
    assert check.qualified and check.qscd
    assert check.issuer == "TEST of SK ID Solutions EID-Q 2024E"

    signer = extract_signer(signature.certificate_der)
    assert signer.display_name == "OK TEST"
    assert signer.country == "EE"


# ------------------------------------------------- generated keys and certificates

def test_signature_made_with_another_key_is_rejected(key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    data = b"payload"
    signature = SignatureData(sign(other, data), "rsassa-pss", PSS_SHA512, make_certificate(key))
    assert verify_signature(data, signature).reason == "signature_mismatch"


@pytest.mark.parametrize(
    "algorithm, params",
    [
        ("sha256WithRSAEncryption", PSS_SHA512),
        ("rsassa-pss", dict(PSS_SHA512, hashAlgorithm="MD5")),
        ("rsassa-pss", dict(PSS_SHA512, saltLength=0)),
        ("rsassa-pss", dict(PSS_SHA512, maskGenAlgorithm={"algorithm": "id-mgf1", "parameters": {"hashAlgorithm": "SHA-256"}})),
        ("rsassa-pss", dict(PSS_SHA512, trailerField="0x01")),
    ],
)
def test_unsupported_algorithms_are_rejected(key, algorithm, params):
    data = b"payload"
    signature = SignatureData(sign(key, data), algorithm, params, make_certificate(key))
    assert verify_signature(data, signature).reason == "unsupported_algorithm"


def test_weak_rsa_keys_are_rejected():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    # a 1024-bit key is too short for SHA-512 with a 64-byte salt, so sign with a shorter salt;
    # the key size check must reject it before the signature is even evaluated
    signature = SignatureData(sign(weak, b"payload", salt_length=32), "rsassa-pss", PSS_SHA512, make_certificate(weak))
    assert verify_signature(b"payload", signature).reason == "unsupported_key"


def test_garbage_certificate_is_rejected(key):
    signature = SignatureData(sign(key, b"payload"), "rsassa-pss", PSS_SHA512, b"not a certificate")
    assert verify_signature(b"payload", signature).reason == "invalid_certificate"
    assert check_certificate(b"not a certificate").reason == "invalid_certificate"


def test_expired_certificate_is_reported(key):
    cert = make_certificate(key, NOW - timedelta(days=30), NOW - timedelta(days=1))
    assert check_certificate(cert).reason == "certificate_expired"


def test_not_yet_valid_certificate_is_reported(key):
    cert = make_certificate(key, NOW + timedelta(days=1), NOW + timedelta(days=30))
    assert check_certificate(cert).reason == "certificate_not_yet_valid"


def test_authentication_certificate_cannot_be_used_for_signing(key):
    cert = make_certificate(key, signing=False)
    assert check_certificate(cert).reason == "not_a_signing_certificate"


def test_self_made_certificate_is_not_qualified(key):
    check = check_certificate(make_certificate(key))
    assert check.valid  # basic checks pass ...
    assert not check.qualified and not check.qscd  # ... but it is not a qualified certificate
