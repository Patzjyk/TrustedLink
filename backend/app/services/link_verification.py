"""Verification of a link every time it is opened (FR-03, FR-04).

A link is trusted only if all of the following hold:

1. it has a stored signature;
2. the data signed by the creator is identical to the link data currently
   stored in the database (destination, code, dates). This detects any later
   modification of the link, e.g. a changed destination URL;
3. the signature is cryptographically valid for that data and the
   certificate (a self-contained JAdES signature for new links, a raw
   RSASSA-PSS value for links created before JAdES);
4. the certificate was valid and qualified at the moment of signing;
5. its issuer is a qualified CA service ("CA/QC", status granted at signing
   time) in an EU trusted list (when the lists are loaded).

Signer information shown to users is taken from the certificate itself, not
from the database columns, so it cannot be altered without breaking the check.
"""
from dataclasses import dataclass
from datetime import datetime

from backend.app.integrations.electronic_signature.provider import SignatureData
from backend.app.models import Link
from backend.app.services.certificate_service import check_certificate, extract_signer
from cryptography import x509

from backend.app.services import jades, trust_anchors
from tools import trusted_lists as tl
from backend.app.services.signature_service import verify_signature
from backend.app.services.url_shortener import link_payload


@dataclass(frozen=True)
class LinkVerification:
    valid: bool
    reason: str | None = None  # why the link is not trusted
    signer_name: str | None = None
    signer_country: str | None = None
    signed_at: datetime | None = None
    provider: str | None = None
    certificate_issuer: str | None = None
    qualified: bool = False
    test_certificate: bool = False  # issued by a TEST CA (Smart-ID DEMO), not legally binding
    trusted_list_checked: bool = False  # issuer looked up in the EU trusted lists
    trusted_list_service: str | None = None  # e.g. "TEST of SK ID Solutions EID-Q 2024E (EE_T)"


def verify_link(link: Link) -> LinkVerification:
    signature = link.signature
    if signature is None:
        return LinkVerification(False, "missing_signature")

    stored = SignatureData(
        signature_value=signature.signature_value,
        signature_algorithm=signature.signature_algorithm,
        algorithm_parameters=signature.algorithm_parameters,
        certificate_der=signature.certificate,
        certificate_level=signature.certificate_level,
    )
    common = {"signed_at": signature.signed_at, "provider": signature.provider}

    # 2. the link must still contain exactly the data that was signed
    if link_payload(link) != signature.signed_payload.encode("utf-8"):
        return LinkVerification(False, "link_modified_after_signing", **common)

    # 3. cryptographic check
    if signature.signature_format == "jades":
        result = jades.verify(signature.jades or "")
        if not result.valid:
            return LinkVerification(False, result.reason, **common)
        # the JAdES file must carry exactly the stored payload, signature value and certificate
        if (
            result.payload != signature.signed_payload.encode("utf-8")
            or result.signature_value != signature.signature_value
            or result.certificate_der != signature.certificate
        ):
            return LinkVerification(False, "signature_mismatch", **common)
    else:
        result = verify_signature(signature.signed_payload.encode("utf-8"), stored)
        if not result.valid:
            return LinkVerification(False, result.reason, **common)

    # 4. certificate at signing time
    certificate = check_certificate(signature.certificate, at=signature.signed_at)
    if not certificate.valid:
        return LinkVerification(False, certificate.reason, **common)
    if not certificate.qualified or signature.certificate_level != "QUALIFIED":
        return LinkVerification(False, "certificate_not_qualified", **common)

    # 5. eIDAS: the issuer must be a qualified CA service granted in an EU trusted list
    lists = trust_anchors.current()
    listed = None
    if lists is not None:
        service = lists.find(x509.load_der_x509_certificate(signature.certificate), {tl.CA_QC}, signature.signed_at)
        if service is None:
            return LinkVerification(False, "untrusted_certificate", **common)
        listed = f"{service.name} ({service.territory})"

    signer = extract_signer(signature.certificate)
    issuer = certificate.issuer or ""
    return LinkVerification(
        valid=True,
        signer_name=signer.display_name,
        signer_country=signer.country,
        certificate_issuer=issuer,
        qualified=True,
        test_certificate=issuer.upper().startswith("TEST "),
        trusted_list_checked=lists is not None,
        trusted_list_service=listed,
        **common,
    )
