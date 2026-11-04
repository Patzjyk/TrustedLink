"""Business logic for creating and resolving shortened links."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models import Link
from backend.app.utils.identifiers import generate_short_code
from backend.app.utils.url_validation import validate_and_normalize_url

MAX_CODE_ATTEMPTS = 5


class LinkNotFoundError(Exception):
    """No link exists for the given short code."""


class LinkUnavailableError(Exception):
    """The link exists but has expired or has been disabled."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason  # "expired" or "disabled"


def create_link(db: Session, raw_url: str, expires_in_days: int | None = None) -> Link:
    """Validate the destination URL and store a new shortened link.

    Raises InvalidURLError if the URL is not acceptable.
    """
    original_url = validate_and_normalize_url(raw_url)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=expires_in_days)
        if expires_in_days
        else None
    )

    # A collision of two random 8-character codes is extremely unlikely,
    # but the unique constraint in the database is the final guarantee.
    for _ in range(MAX_CODE_ATTEMPTS):
        link = Link(
            short_code=generate_short_code(),
            original_url=original_url,
            expires_at=expires_at,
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


def get_available_link(db: Session, short_code: str) -> Link:
    """Return an active, non-expired link or raise an error explaining why not."""
    link = db.scalar(select(Link).where(Link.short_code == short_code))
    if link is None:
        raise LinkNotFoundError(short_code)
    if not link.is_active:
        raise LinkUnavailableError("disabled")
    if link.expires_at is not None and link.expires_at <= datetime.now(timezone.utc):
        raise LinkUnavailableError("expired")
    return link
