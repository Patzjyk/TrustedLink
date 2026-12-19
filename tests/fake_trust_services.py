"""Simulated eIDAS trust services for tests: a TSA (RFC 3161) and an OCSP responder.

Both are certified by the fake qualified CA from tests/fakes.py, and their
answers are real, verifiable DER structures, so the production parsing and
verification code is exercised.
"""
import hashlib
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from asn1crypto import algos, cms, core, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from backend.app.services import revocation, timestamp
from tests.fakes import FAKE_OCSP_URL, fake_ca

DER = serialization.Encoding.DER


@lru_cache
def fake_tsa() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    ca_key, ca_certificate = fake_ca()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TEST Fake Qualified TSA"),
                                 x509.NameAttribute(NameOID.COUNTRY_NAME, "EE")]))
        .issuer_name(ca_certificate.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10)).not_valid_after(now + timedelta(days=1000))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            x509.oid.AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(FAKE_OCSP_URL))]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, certificate


def make_token(data: bytes, gen_time: datetime | None = None, nonce: int | None = None,
               imprint_data: bytes | None = None) -> bytes:
    """A real RFC 3161 TimeStampToken over *data* signed by the fake TSA."""
    key, certificate = fake_tsa()
    tst_info = tsp.TSTInfo({
        "version": 1,
        "policy": "1.3.6.1.4.1.99999.1",
        "message_imprint": {"hash_algorithm": {"algorithm": "sha256"},
                            "hashed_message": hashlib.sha256(imprint_data if imprint_data is not None else data).digest()},
        "serial_number": 1,
        "gen_time": (gen_time or datetime.now(timezone.utc)).replace(microsecond=0),
        "nonce": nonce,
    })
    tst_der = tst_info.dump()
    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["tst_info"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(tst_der).digest()]}),
        # ESS signing-certificate-v2 (RFC 5816), as real TSAs include
        cms.CMSAttribute({"type": "signing_certificate_v2", "values": [tsp.SigningCertificateV2({"certs": [
            {"cert_hash": hashlib.sha256(certificate.public_bytes(DER)).digest()}]})]}),
    ])
    signature = key.sign(b"\x31" + signed_attrs.dump()[1:], padding.PKCS1v15(), hashes.SHA256())
    asn1_cert = asn1_x509.Certificate.load(certificate.public_bytes(DER))
    signed_data = cms.SignedData({
        "version": "v3",
        "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha256"})],
        "encap_content_info": {"content_type": "tst_info", "content": core.ParsableOctetString(tst_der)},
        "certificates": [asn1_cert],
        "signer_infos": [{
            "version": "v1",
            "sid": cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber({
                "issuer": asn1_cert.issuer, "serial_number": asn1_cert.serial_number})}),
            "digest_algorithm": {"algorithm": "sha256"},
            "signed_attrs": signed_attrs,
            "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
            "signature": signature,
        }],
    })
    return cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()


def make_ocsp(certificate_der: bytes, status: str = "good") -> bytes:
    ca_key, ca_certificate = fake_ca()
    certificate = x509.load_der_x509_certificate(certificate_der)
    now = datetime.now(timezone.utc)
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=certificate, issuer=ca_certificate, algorithm=hashes.SHA1(),
        cert_status=ocsp.OCSPCertStatus.REVOKED if status == "revoked" else ocsp.OCSPCertStatus.GOOD,
        this_update=now, next_update=now + timedelta(days=1),
        revocation_time=now - timedelta(days=1) if status == "revoked" else None,
        revocation_reason=None,
    ).responder_id(ocsp.OCSPResponderEncoding.HASH, ca_certificate)
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(DER)


class FakeTrustServices:
    """Drop-in replacement for integrations.trust_services.TrustServices.

    mode: "ok", "tsa_down" (no time-stamp), "ocsp_down" (B-T only), "revoked".
    """

    def __init__(self, mode: str = "ok"):
        self.mode = mode
        self.timestamped: list[bytes] = []

    def timestamp(self, data: bytes) -> bytes:
        if self.mode == "tsa_down":
            raise timestamp.TimestampError("trust_service_unavailable")
        self.timestamped.append(data)
        token = make_token(data)
        timestamp.verify_token(token, data)
        return token

    def issuer_certificate(self, certificate_der: bytes) -> bytes:
        return fake_ca()[1].public_bytes(DER)

    def ocsp(self, certificate_der: bytes, issuer_der: bytes) -> bytes:
        if self.mode == "ocsp_down":
            raise revocation.RevocationError("trust_service_unavailable")
        response = make_ocsp(certificate_der, "revoked" if self.mode == "revoked" else "good")
        info = revocation.verify_response(response, certificate_der, issuer_der)
        if info.status != "good":
            raise revocation.RevocationError(f"certificate_{info.status}")
        return response


def fake_trusted_lists():
    """Trusted lists with the fake CA (CA/QC) and the fake TSA (TSA/QTST), granted 30 days ago."""
    from tools import trusted_lists as tl
    granted = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
    since = datetime.now(timezone.utc) - timedelta(days=30)
    return tl.TrustedLists([
        tl.TrustService("EE", "Fake QTSP", "TEST Fake Qualified CA", tl.CA_QC, [fake_ca()[1]], [(granted, since)]),
        tl.TrustService("EE", "Fake QTSP", "TEST Fake Qualified TSA", tl.TSA_QTST, [fake_tsa()[1]], [(granted, since)]),
    ], ["simulated trusted list"])
