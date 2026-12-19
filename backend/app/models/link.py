from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.base import Base

if TYPE_CHECKING:
    from backend.app.models.signature import Signature


class LinkStatus:
    """Lifecycle of a link. Only ACTIVE links can be opened."""

    PENDING_CERTIFICATE = "pending_certificate"  # waiting for the creator to choose the signing certificate
    PENDING_SIGNATURE = "pending_signature"  # waiting for the creator to sign
    ACTIVE = "active"  # signed and verified
    SIGNING_FAILED = "signing_failed"  # refused, timed out or the signature was invalid
    LEGACY_UNSIGNED = "legacy_unsigned"  # created before signing was introduced


class Link(Base):
    """A shortened link and the destination URL it points to (FR-01).

    A link becomes usable only after its creator has signed it (FR-02).
    The signature is stored in the separate "signatures" table.
    """

    __tablename__ = "links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    # Random identifier used in the short URL, e.g. /aB3dE9xQ
    short_code: Mapped[str] = mapped_column(
        String(16), unique=True, index=True, nullable=False
    )

    # Destination URL exactly as it is signed and redirected to
    original_url: Mapped[str] = mapped_column(Text, nullable=False)

    # Part of the signed data, therefore set by the application with
    # second precision (see services/signed_payload.py)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Optional expiration (FR-09); NULL means the link does not expire
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Allows disabling a single link without deleting its history
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False
    )

    status: Mapped[str] = mapped_column(
        String(20), default=LinkStatus.PENDING_SIGNATURE, nullable=False, index=True
    )

    # Provider session of the signing process while status is pending_signature
    signing_session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Version of the signed payload (services/signed_payload.py): 1 = raw
    # signature (old links), 2 = JAdES signature with the full short URL
    payload_version: Mapped[int] = mapped_column(
        Integer, default=2, server_default="1", nullable=False
    )

    # Full short URL as published and signed (payload version 2)
    short_url: Mapped[str | None] = mapped_column(Text, nullable=True)

    # While signing: provider account of the chosen certificate (Smart-ID
    # documentNumber), the JAdES protected header that references that
    # certificate, and the verification code shown to the signer
    signer_account: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pending_jades_header: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_code: Mapped[str | None] = mapped_column(String(8), nullable=True)

    # Machine-readable reason when status is signing_failed, e.g. "user_refused"
    signing_failure_reason: Mapped[str | None] = mapped_column(String(50), nullable=True)

    signature: Mapped["Signature | None"] = relationship(
        back_populates="link", uselist=False, cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Link short_code={self.short_code!r} status={self.status!r}>"
