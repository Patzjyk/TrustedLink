"""Certificate status (OCSP, RFC 6960) obtained from the certificate issuer.

The OCSP response is signed by the qualified trust service provider that
issued the signer's certificate, not by TrustedLink. Embedded in the JAdES
file (rVals) together with the issuer certificate (xVals), it lets anyone
check later, offline, that the certificate was not revoked when the link was
signed (JAdES baseline LT).
"""
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID


class RevocationError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class OcspInfo:
    status: str  # "good", "revoked", "unknown"
    produced_at: datetime
    responder_certificate_der: bytes


def aia_urls(certificate: x509.Certificate, method) -> list[str]:
    try:
        aia = certificate.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return []
    return [d.access_location.value for d in aia if d.access_method == method]


def ocsp_url(certificate_der: bytes) -> str:
    urls = aia_urls(x509.load_der_x509_certificate(certificate_der), AuthorityInformationAccessOID.OCSP)
    if not urls:
        raise RevocationError("no_ocsp_url")
    return urls[0]


def issuer_url(certificate_der: bytes) -> str:
    urls = aia_urls(x509.load_der_x509_certificate(certificate_der), AuthorityInformationAccessOID.CA_ISSUERS)
    if not urls:
        raise RevocationError("no_issuer_url")
    return urls[0]


def load_certificate_any(data: bytes) -> bytes:
    """Return DER from a DER or PEM certificate download."""
    if data.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_certificate(data).public_bytes(serialization.Encoding.DER)
    return x509.load_der_x509_certificate(data).public_bytes(serialization.Encoding.DER)


def build_request(certificate_der: bytes, issuer_der: bytes) -> bytes:
    request = ocsp.OCSPRequestBuilder().add_certificate(
        x509.load_der_x509_certificate(certificate_der), x509.load_der_x509_certificate(issuer_der), hashes.SHA1()
    ).build()
    return request.public_bytes(serialization.Encoding.DER)


def verify_response(response_der: bytes, certificate_der: bytes, issuer_der: bytes) -> OcspInfo:
    """Verify an OCSP response for *certificate_der* issued by *issuer_der*."""
    certificate = x509.load_der_x509_certificate(certificate_der)
    issuer = x509.load_der_x509_certificate(issuer_der)
    try:
        response = ocsp.load_der_ocsp_response(response_der)
    except ValueError:
        raise RevocationError("invalid_ocsp_response")
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise RevocationError("ocsp_not_successful")

    single = next((r for r in response.responses if r.serial_number == certificate.serial_number), None)
    if single is None:
        raise RevocationError("ocsp_wrong_certificate")
    expected = ocsp.OCSPRequestBuilder().add_certificate(certificate, issuer, single.hash_algorithm).build()
    if single.issuer_key_hash != expected.issuer_key_hash or single.issuer_name_hash != expected.issuer_name_hash:
        raise RevocationError("ocsp_wrong_certificate")

    responder = _responder(response, issuer)
    _verify_signature(response, responder)
    status = {ocsp.OCSPCertStatus.GOOD: "good", ocsp.OCSPCertStatus.REVOKED: "revoked"}.get(single.certificate_status, "unknown")
    return OcspInfo(status, response.produced_at_utc, responder.public_bytes(serialization.Encoding.DER))


def _responder(response, issuer: x509.Certificate) -> x509.Certificate:
    """The issuer itself, or a delegated responder certified by the issuer (RFC 6960, 4.2.2.2)."""
    def matches(candidate: x509.Certificate) -> bool:
        if response.responder_name is not None:
            return candidate.subject == response.responder_name
        digest = hashes.Hash(hashes.SHA1())
        digest.update(candidate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
                      if isinstance(candidate.public_key(), rsa.RSAPublicKey) else
                      candidate.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
        return digest.finalize() == response.responder_key_hash

    if matches(issuer):
        return issuer
    for candidate in response.certificates:
        if matches(candidate):
            try:
                candidate.verify_directly_issued_by(issuer)
                eku = candidate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
                break
            if ExtendedKeyUsageOID.OCSP_SIGNING in eku:
                return candidate
    raise RevocationError("ocsp_responder_not_authorised")


def _verify_signature(response, responder: x509.Certificate) -> None:
    key = responder.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(response.signature, response.tbs_response_bytes, padding.PKCS1v15(), response.signature_hash_algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(response.signature, response.tbs_response_bytes, ec.ECDSA(response.signature_hash_algorithm))
        else:
            raise RevocationError("unsupported_algorithm")
    except InvalidSignature:
        raise RevocationError("ocsp_signature_invalid")
