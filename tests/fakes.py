"""A simulated signature provider for tests (no network, no phone).

It signs exactly like Smart-ID (RSASSA-PSS, SHA-512) with a locally generated
key and a certificate that carries the qualified-certificate statements, so
the real verification code in TrustedLink is exercised.
"""
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from backend.app.integrations.electronic_signature.provider import (
    SignatureData,
    SignatureProvider,
    CertificateChoiceResult,
    SignatureProviderError,
    SignerIdentity,
    SigningResult,
    SigningSession,
    SigningStatus,
)

PSS_SHA512 = {
    "hashAlgorithm": "SHA-512",
    "maskGenAlgorithm": {"algorithm": "id-mgf1", "parameters": {"hashAlgorithm": "SHA-512"}},
    "saltLength": 64,
    "trailerField": "0xbc",
}
# qcStatements: QcCompliance (0.4.0.1862.1.1) and QcSSCD (0.4.0.1862.1.4)
_QC_STATEMENTS = bytes.fromhex("3014" "3008060604008e460101" "3008060604008e460104")


FAKE_OCSP_URL = "http://ocsp.fake-qtsp.test"
FAKE_CA_ISSUERS_URL = "http://ca.fake-qtsp.test/ca.der"


@lru_cache
def fake_ca() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """A simulated qualified trust service provider CA (root) that issues signer and TSA certificates."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TEST Fake Qualified CA"),
                      x509.NameAttribute(NameOID.COUNTRY_NAME, "EE")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30)).not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


@lru_cache
def signing_key_and_certificate(qualified: bool = True, owner: str = "main") -> tuple[rsa.RSAPrivateKey, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "EE"),
        x509.NameAttribute(NameOID.GIVEN_NAME, "MARI"),
        x509.NameAttribute(NameOID.SURNAME, "MAASIKAS"),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, "PNOEE-48010010000"),
        x509.NameAttribute(NameOID.COMMON_NAME, "MAASIKAS,MARI"),
    ])
    ca_key, ca_certificate = fake_ca()
    issuer = ca_certificate.subject
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365))
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=True, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(x509.oid.AuthorityInformationAccessOID.OCSP,
                                   x509.UniformResourceIdentifier(FAKE_OCSP_URL)),
            x509.AccessDescription(x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                                   x509.UniformResourceIdentifier(FAKE_CA_ISSUERS_URL)),
        ]), critical=False)
    )
    if qualified:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3"), _QC_STATEMENTS),
            critical=False,
        )
    # The genuine signer is certified by the CA; the "attacker" makes a look-alike
    # certificate with the same issuer name but signs it with its own key.
    signer_of_certificate = key if owner == "attacker" else ca_key
    certificate = builder.sign(signer_of_certificate, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    return key, certificate


def other_key_and_certificate() -> tuple[rsa.RSAPrivateKey, bytes]:
    """A second genuine qualified certificate from the same CA (another account)."""
    return signing_key_and_certificate(True, "second")


def attacker_key_and_certificate() -> tuple[rsa.RSAPrivateKey, bytes]:
    """A self-made look-alike: same issuer name and QC statements, but not signed by the CA."""
    return signing_key_and_certificate(True, "attacker")


class FakeSignatureProvider(SignatureProvider):
    """Behaviour is chosen with the *outcome* attribute:

    "ok"               the signer signs exactly the requested data
    "running"          the signer has not answered yet
    "user_refused"     the signer refuses
    "tampered"         a valid signature, but over different data
    "not_qualified"    certificate level ADVANCED instead of QUALIFIED
    "unqualified_cert" level QUALIFIED reported, but the certificate has no QC statements
    "cert_refused"     the signer refuses to choose a certificate
    "other_cert"       the signature is made with a different certificate than the chosen one
    "start:<reason>"   start_certificate_choice() fails with the given provider error reason
    "sign:<reason>"    start_signing() fails with the given provider error reason
    """

    name = "fake"

    def __init__(self, outcome: str = "ok"):
        self.outcome = outcome
        self.sessions: dict[str, bytes] = {}
        self.choices: list[SignerIdentity] = []
        self.started: list[tuple[str, bytes, str, str]] = []

    def start_certificate_choice(self, signer):
        if self.outcome.startswith("start:"):
            raise SignatureProviderError(self.outcome[6:], "Simulated provider error.")
        self.choices.append(signer)
        return f"fake-choice-{len(self.choices)}"

    def get_certificate_choice(self, session_id, wait_seconds=0):
        if self.outcome == "running_choice":
            return CertificateChoiceResult(SigningStatus.RUNNING)
        if self.outcome == "cert_refused":
            return CertificateChoiceResult(SigningStatus.FAILED, failure_reason="user_refused_cert_choice")
        _, certificate = signing_key_and_certificate(qualified=self.outcome != "unqualified_cert")
        level = "ADVANCED" if self.outcome == "not_qualified" else "QUALIFIED"
        return CertificateChoiceResult(SigningStatus.COMPLETED, certificate, level, "PNOEE-48010010000-FAKE-Q")

    def start_signing(self, account, data, confirmation_text, short_text):
        if self.outcome.startswith("sign:"):
            raise SignatureProviderError(self.outcome[5:], "Simulated provider error.")
        self.started.append((account, data, confirmation_text, short_text))
        session_id = f"fake-session-{len(self.sessions) + 1}"
        self.sessions[session_id] = data
        return SigningSession(session_id=session_id, verification_code="4321")

    def get_result(self, session_id, wait_seconds=0):
        data = self.sessions.get(session_id)
        if data is None:
            return SigningResult(SigningStatus.FAILED, failure_reason="session_not_found")
        if self.outcome == "running":
            return SigningResult(SigningStatus.RUNNING)
        if self.outcome == "user_refused":
            return SigningResult(SigningStatus.FAILED, failure_reason="user_refused")

        key, certificate = signing_key_and_certificate(qualified=self.outcome != "unqualified_cert")
        if self.outcome == "other_cert":
            key, certificate = other_key_and_certificate()
        signed = data + b"x" if self.outcome == "tampered" else data
        value = key.sign(signed, padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64), hashes.SHA512())
        return SigningResult(
            SigningStatus.COMPLETED,
            signature=SignatureData(
                signature_value=value,
                signature_algorithm="rsassa-pss",
                algorithm_parameters=PSS_SHA512,
                certificate_der=certificate,
                certificate_level="ADVANCED" if self.outcome == "not_qualified" else "QUALIFIED",
            ),
        )
