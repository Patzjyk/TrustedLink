"""Business logic for creating, signing and resolving shortened links.

Lifecycle of a link:

    create_link()          -> status "pending_signature", signing started at the provider
    update_signing_status() -> "active" after the signature has been verified,
                               or "signing_failed" (refused, timeout, invalid signature)
    get_available_link()   -> only active, enabled, non-expired links
"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.integrations.electronic_signature.provider import (
    SignatureData,
    SignatureProvider,
    SignatureProviderError,
    SignerIdentity,
    SigningStatus,
)
from backend.app.models import Link, LinkStatus, Signature
from backend.app.services.certificate_service import check_certificate, extract_signer
from backend.app.services.signature_service import verify_signature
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
    """The exact bytes the creator of *link* is asked to sign."""
    return build_link_payload(link.short_code, link.original_url, link.created_at, link.expires_at)


def create_link(
    db: Session,
    provider: SignatureProvider,
    raw_url: str,
    signer: SignerIdentity,
    expires_in_days: int | None = None,
) -> tuple[Link, str]:
    """Create a link and start its signing. Returns the link and the verification code.

    Raises InvalidURLError if the URL is not acceptable and SigningStartError if
    the signature provider refused the request.
    """
    original_url = validate_and_normalize_url(raw_url)
    # created_at is part of the signed data, so it is set here with second precision
    created_at = datetime.now(timezone.utc).replace(microsecond=0)
    expires_at = created_at + timedelta(days=expires_in_days) if expires_in_days else None

    link = _insert_with_unique_code(db, original_url, created_at, expires_at)

    host = urlsplit(original_url).hostname or original_url
    try:
        session = provider.start_signing(signer, link_payload(link), f"TrustedLink: {host}")
    except SignatureProviderError as error:
        link.status = LinkStatus.SIGNING_FAILED
        link.signing_failure_reason = error.reason
        db.commit()
        raise SigningStartError(error)

    link.signing_session_id = session.session_id
    db.commit()
    db.refresh(link)
    return link, session.verification_code


def _insert_with_unique_code(db: Session, original_url: str, created_at, expires_at) -> Link:
    # A collision of two random 8-character codes is extremely unlikely,
    # but the unique constraint in the database is the final guarantee.
    for _ in range(MAX_CODE_ATTEMPTS):
        link = Link(
            short_code=generate_short_code(),
            original_url=original_url,
            created_at=created_at,
            expires_at=expires_at,
            status=LinkStatus.PENDING_SIGNATURE,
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
    db: Session, provider: SignatureProvider, short_code: str, wait_seconds: float = 0
) -> Link:
    """Ask the provider about a pending signature and update the link accordingly."""
    link = db.scalar(select(Link).where(Link.short_code == short_code))
    if link is None:
        raise LinkNotFoundError(short_code)
    if link.status != LinkStatus.PENDING_SIGNATURE or not link.signing_session_id:
        return link

    result = provider.get_result(link.signing_session_id, wait_seconds=wait_seconds)
    if result.status == SigningStatus.RUNNING:
        return link

    # Lock the row so that two simultaneous status requests cannot both store a signature
    link = db.scalar(select(Link).where(Link.id == link.id).with_for_update())
    if link.status != LinkStatus.PENDING_SIGNATURE:
        db.commit()
        return link

    if result.status == SigningStatus.FAILED:
        _fail(link, result.failure_reason or "unknown")
    else:
        problem = _verification_problem(link, result.signature)
        if problem:
            _fail(link, problem)
        else:
            _activate(db, link, provider.name, result.signature)

    db.commit()
    db.refresh(link)
    return link


def _verification_problem(link: Link, signature: SignatureData) -> str | None:
    """Return why the received signature cannot be accepted, or None if it is fine."""
    if signature.certificate_level != REQUIRED_CERTIFICATE_LEVEL:
        return "certificate_not_qualified"
    verification = verify_signature(link_payload(link), signature)
    if not verification.valid:
        return verification.reason
    certificate = check_certificate(signature.certificate_der)
    if not certificate.valid:
        return certificate.reason
    if not certificate.qualified:
        return "certificate_not_qualified"
    return None


def _fail(link: Link, reason: str) -> None:
    link.status = LinkStatus.SIGNING_FAILED
    link.signing_failure_reason = reason[:50]
    link.signing_session_id = None


def _activate(db: Session, link: Link, provider_name: str, signature: SignatureData) -> None:
    certificate = check_certificate(signature.certificate_der)
    signer = extract_signer(signature.certificate_der)
    db.add(Signature(
        link_id=link.id,
        provider=provider_name,
        signed_payload=link_payload(link).decode("utf-8"),
        signature_value=signature.signature_value,
        signature_algorithm=signature.signature_algorithm,
        algorithm_parameters=signature.algorithm_parameters,
        certificate=signature.certificate_der,
        certificate_level=signature.certificate_level,
        certificate_issuer=certificate.issuer,
        certificate_not_after=certificate.not_after,
        signer_name=signer.display_name[:200],
        signer_country=signer.country,
    ))
    link.status = LinkStatus.ACTIVE
    link.signing_session_id = None
    link.signing_failure_reason = None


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
