"""Business logic for creating, signing and resolving shortened links.

Lifecycle of a link:

    create_link()           -> status "pending_certificate": the creator is asked
                               which signing certificate to use
    update_signing_status() -> "pending_signature": JAdES header built for that
                               certificate, signing started (destination URL shown
                               on the signer's device)
                            -> "active" after the JAdES signature has been verified,
                               or "signing_failed" (refused, timeout, invalid signature)
    get_available_link()   -> only active, enabled, non-expired links
"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.integrations.electronic_signature.provider import (
    SignatureData,
    SignatureProvider,
    SignatureProviderError,
    SignerIdentity,
    SigningStatus,
)
from backend.app.models import Link, LinkStatus, Signature
from backend.app.services.certificate_service import check_certificate, extract_signer
from backend.app.integrations.trust_services import TrustServices
from cryptography import x509

from backend.app.services import jades, transparency_log, trust_anchors
from tools import trusted_lists as tl
from backend.app.services.augmentation import augment
from backend.app.services.signed_payload import build_link_payload
from backend.app.utils.identifiers import generate_short_code
from backend.app.utils.url_validation import validate_and_normalize_url

MAX_CODE_ATTEMPTS = 5
REQUIRED_CERTIFICATE_LEVEL = "QUALIFIED"


class LinkNotFoundError(Exception):
    """No link exists for the given short code."""


class LinkUnavailableError(Exception):
    """The link exists but cannot be used."""

    def __init__(self, reason: str):
        super().__init__(reason)
        # "expired", "disabled", "pending_signature", "signing_failed" or "legacy_unsigned"
        self.reason = reason


class SigningStartError(Exception):
    """The signing process could not be started; the link was not created."""

    def __init__(self, error: SignatureProviderError):
        super().__init__(error.message)
        self.reason = error.reason
        self.message = error.message


def link_payload(link: Link) -> bytes:
    """The link data the creator of *link* signs (the JAdES payload for version 2)."""
    return build_link_payload(
        link.short_code, link.original_url, link.created_at, link.expires_at,
        version=link.payload_version, short_url=link.short_url,
    )


MAX_CONFIRMATION_TEXT = 200
MAX_SHORT_TEXT = 60


def confirmation_texts(link: Link) -> tuple[str, str]:
    """Texts shown on the signer's own device before the PIN is entered.

    The full destination is shown whenever it fits into 200 characters, so the
    signer can notice a substituted URL even if the TrustedLink web page that
    started the signing was compromised. A longer URL is shortened in the
    middle, keeping the host and the end of the address.
    """
    prefix = "Sign short link to: "  # Smart-ID rejects newlines in display texts
    url = link.original_url
    room = MAX_CONFIRMATION_TEXT - len(prefix)
    if len(url) > room:
        host_end = url.find("/", url.find("//") + 2)
        head = url[: max(host_end, 0) + 1] if host_end > 0 else url[:room // 2]
        tail_room = room - len(head) - 1
        url = head + "\u2026" + url[-tail_room:] if tail_room > 0 else url[: room - 1] + "\u2026"
    host = urlsplit(link.original_url).hostname or link.original_url
    return prefix + url, f"TrustedLink: {host}"[:MAX_SHORT_TEXT]


def create_link(
    db: Session,
    provider: SignatureProvider,
    raw_url: str,
    signer: SignerIdentity,
    expires_in_days: int | None = None,
) -> tuple[Link, str | None]:
    """Create a link and start the certificate choice. Returns the link and the
    verification code (None: it is known only once the signing session starts).

    Raises InvalidURLError if the URL is not acceptable and SigningStartError if
    the signature provider refused the request.
    """
    original_url = validate_and_normalize_url(raw_url)
    # created_at is part of the signed data, so it is set here with second precision
    created_at = datetime.now(timezone.utc).replace(microsecond=0)
    expires_at = created_at + timedelta(days=expires_in_days) if expires_in_days else None

    link = _insert_with_unique_code(db, original_url, created_at, expires_at)

    try:
        session_id = provider.start_certificate_choice(signer)
    except SignatureProviderError as error:
        link.status = LinkStatus.SIGNING_FAILED
        link.signing_failure_reason = error.reason
        db.commit()
        raise SigningStartError(error)

    link.signing_session_id = session_id
    db.commit()
    db.refresh(link)
    return link, None


def _insert_with_unique_code(db: Session, original_url: str, created_at, expires_at) -> Link:
    # A collision of two random 8-character codes is extremely unlikely,
    # but the unique constraint in the database is the final guarantee.
    for _ in range(MAX_CODE_ATTEMPTS):
        short_code = generate_short_code()
        link = Link(
            short_code=short_code,
            original_url=original_url,
            created_at=created_at,
            expires_at=expires_at,
            payload_version=2,
            short_url=f"{settings.PUBLIC_BASE_URL.rstrip('/')}/{short_code}",
            status=LinkStatus.PENDING_CERTIFICATE,
        )
        db.add(link)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            continue
        db.refresh(link)
        return link
    raise RuntimeError("Could not generate a unique short code.")


def update_signing_status(
    db: Session, provider: SignatureProvider, short_code: str, wait_seconds: float = 0,
    trust_services: "TrustServices | None" = None,
) -> Link:
    """Advance a link that is waiting for its creator: certificate choice, then signing."""
    link = db.scalar(select(Link).where(Link.short_code == short_code))
    if link is None:
        raise LinkNotFoundError(short_code)

    if link.status == LinkStatus.PENDING_CERTIFICATE and link.signing_session_id:
        choice = provider.get_certificate_choice(link.signing_session_id, wait_seconds=wait_seconds)
        if choice.status == SigningStatus.RUNNING:
            return link
        link = _lock(db, link)
        if link.status != LinkStatus.PENDING_CERTIFICATE:
            db.commit()
            return link
        if choice.status == SigningStatus.FAILED:
            _fail(link, choice.failure_reason or "unknown")
            db.commit()
            return link
        problem = _certificate_problem(choice.certificate_der, choice.certificate_level)
        if problem:
            _fail(link, problem)
            db.commit()
            return link
        _start_signing(db, provider, link, choice.account, choice.certificate_der)
        db.commit()
        db.refresh(link)
        wait_seconds = 0  # the signer has just been asked; do not block this request again

    if link.status != LinkStatus.PENDING_SIGNATURE or not link.signing_session_id:
        return link

    result = provider.get_result(link.signing_session_id, wait_seconds=wait_seconds)
    if result.status == SigningStatus.RUNNING:
        return link

    # Lock the row so that two simultaneous status requests cannot both store a signature
    link = _lock(db, link)
    if link.status != LinkStatus.PENDING_SIGNATURE:
        db.commit()
        return link

    if result.status == SigningStatus.FAILED:
        _fail(link, result.failure_reason or "unknown")
    else:
        document, problem = _check_signed_result(link, result.signature)
        if problem:
            _fail(link, problem)
        else:
            _activate(db, link, provider.name, result.signature, document)

    db.commit()
    db.refresh(link)
    if link.status == LinkStatus.ACTIVE and link.signature is not None and link.signature.signature_format == "jades":
        if trust_services is not None:
            augment(db, link.signature, trust_services)
        transparency_log.append(db, link, trust_services)
        db.refresh(link)
    return link


def _lock(db: Session, link: Link) -> Link:
    return db.scalar(select(Link).where(Link.id == link.id).with_for_update())


def _start_signing(db: Session, provider: SignatureProvider, link: Link, account: str, certificate_der: bytes) -> None:
    header = jades.protected_header(certificate_der, datetime.now(timezone.utc))
    confirmation, short_text = confirmation_texts(link)
    try:
        session = provider.start_signing(account, jades.signing_input(header, link_payload(link)), confirmation, short_text)
    except SignatureProviderError as error:
        _fail(link, error.reason)
        return
    link.status = LinkStatus.PENDING_SIGNATURE
    link.signer_account = account
    link.pending_jades_header = header
    link.signing_session_id = session.session_id
    link.verification_code = session.verification_code


def _certificate_problem(certificate_der: bytes, level: str | None) -> str | None:
    if level != REQUIRED_CERTIFICATE_LEVEL:
        return "certificate_not_qualified"
    certificate = check_certificate(certificate_der)
    if not certificate.valid:
        return certificate.reason
    if not certificate.qualified:
        return "certificate_not_qualified"
    lists = trust_anchors.current()
    if lists is not None and lists.find(x509.load_der_x509_certificate(certificate_der), {tl.CA_QC},
                                        datetime.now(timezone.utc)) is None:
        return "untrusted_certificate"
    return None


def _check_signed_result(link: Link, signature: SignatureData) -> tuple[dict | None, str | None]:
    """Assemble the JAdES document and return (document, None) or (None, why it is not acceptable)."""
    problem = _certificate_problem(signature.certificate_der, signature.certificate_level)
    if problem:
        return None, problem
    document = jades.assemble(link.pending_jades_header, link_payload(link), signature.signature_value)
    verification = jades.verify(document)
    if not verification.valid:
        return None, verification.reason
    # The certificate that signed must be the one referenced in the signed header
    if verification.certificate_der != signature.certificate_der:
        return None, "certificate_reference_mismatch"
    return document, None


def _fail(link: Link, reason: str) -> None:
    link.status = LinkStatus.SIGNING_FAILED
    link.signing_failure_reason = reason[:50]
    _clear_signing_state(link)


def _clear_signing_state(link: Link) -> None:
    link.signing_session_id = None
    link.pending_jades_header = None
    link.verification_code = None


def _activate(db: Session, link: Link, provider_name: str, signature: SignatureData, document: dict) -> None:
    certificate = check_certificate(signature.certificate_der)
    signer = extract_signer(signature.certificate_der)
    db.add(Signature(
        link_id=link.id,
        provider=provider_name,
        signature_format="jades",
        jades=jades.dumps(document),
        jades_level="B-B",
        signed_payload=link_payload(link).decode("utf-8"),
        signature_value=signature.signature_value,
        signature_algorithm=signature.signature_algorithm,
        algorithm_parameters=signature.algorithm_parameters or jades.PSS_SHA512_PARAMETERS,
        certificate=signature.certificate_der,
        certificate_level=signature.certificate_level,
        certificate_issuer=certificate.issuer,
        certificate_not_after=certificate.not_after,
        signer_name=signer.display_name[:200],
        signer_country=signer.country,
    ))
    link.status = LinkStatus.ACTIVE
    link.signing_failure_reason = None
    _clear_signing_state(link)


def get_link_by_code(db: Session, short_code: str) -> Link:
    """Return the link with *short_code* in any state, or raise LinkNotFoundError."""
    link = db.scalar(select(Link).where(Link.short_code == short_code))
    if link is None:
        raise LinkNotFoundError(short_code)
    return link


def get_available_link(db: Session, short_code: str) -> Link:
    """Return an active, signed, enabled and non-expired link, or raise why not."""
    link = get_link_by_code(db, short_code)
    if link.status != LinkStatus.ACTIVE:
        raise LinkUnavailableError(link.status)
    if not link.is_active:
        raise LinkUnavailableError("disabled")
    if link.expires_at is not None and link.expires_at <= datetime.now(timezone.utc):
        raise LinkUnavailableError("expired")
    return link
