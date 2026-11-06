"""Inspection of signer certificates.

This module extracts signer information and performs the basic checks done in
step 4 (validity period, key usage, qualified certificate statements).
Certification path validation and revocation checking (OCSP/CRL) are added
in a later step.
"""
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

# DER encodings of ETSI EN 319 412-5 QC statement identifiers
_QC_COMPLIANCE = bytes.fromhex("060604008e460101")  # 0.4.0.1862.1.1
_QC_SSCD = bytes.fromhex("060604008e460104")  # 0.4.0.1862.1.4
_QC_STATEMENTS_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3")


@dataclass(frozen=True)
class SignerInfo:
    given_name: str | None
    surname: str | None
    common_name: str | None
    country: str | None
    serial_number: str | None  # e.g. PNOEE-40504040001; personal data, never displayed

    @property
    def display_name(self) -> str:
        if self.given_name or self.surname:
            return " ".join(part for part in (self.given_name, self.surname) if part)
        return self.common_name or "Unknown signer"


@dataclass(frozen=True)
class CertificateCheck:
    valid: bool
    reason: str | None = None
    issuer: str | None = None
    not_after: datetime | None = None
    qualified: bool = False  # QcCompliance statement present
    qscd: bool = False  # key is on a qualified signature creation device


def _attribute(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def extract_signer(certificate_der: bytes) -> SignerInfo:
    subject = x509.load_der_x509_certificate(certificate_der).subject
    return SignerInfo(
        given_name=_attribute(subject, NameOID.GIVEN_NAME),
        surname=_attribute(subject, NameOID.SURNAME),
        common_name=_attribute(subject, NameOID.COMMON_NAME),
        country=_attribute(subject, NameOID.COUNTRY_NAME),
        serial_number=_attribute(subject, NameOID.SERIAL_NUMBER),
    )


def check_certificate(certificate_der: bytes, at: datetime | None = None) -> CertificateCheck:
    """Basic checks of a signing certificate at time *at* (default: now)."""
    at = at or datetime.now(timezone.utc)
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
    except ValueError:
        return CertificateCheck(False, "invalid_certificate")

    issuer = _attribute(certificate.issuer, NameOID.COMMON_NAME)
    common = {"issuer": issuer, "not_after": certificate.not_valid_after_utc}

    try:
        qc_value = certificate.extensions.get_extension_for_oid(_QC_STATEMENTS_OID).value
        qc_bytes = qc_value.value if isinstance(qc_value, x509.UnrecognizedExtension) else b""
    except x509.ExtensionNotFound:
        qc_bytes = b""
    common["qualified"] = _QC_COMPLIANCE in qc_bytes
    common["qscd"] = _QC_SSCD in qc_bytes

    if at < certificate.not_valid_before_utc:
        return CertificateCheck(False, "certificate_not_yet_valid", **common)
    if at > certificate.not_valid_after_utc:
        return CertificateCheck(False, "certificate_expired", **common)

    try:
        key_usage = certificate.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    except x509.ExtensionNotFound:
        return CertificateCheck(False, "not_a_signing_certificate", **common)
    if not key_usage.content_commitment:  # a.k.a. nonRepudiation
        return CertificateCheck(False, "not_a_signing_certificate", **common)

    return CertificateCheck(True, **common)
