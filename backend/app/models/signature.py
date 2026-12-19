from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.types import JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.base import Base

if TYPE_CHECKING:
    from backend.app.models.link import Link


class Signature(Base):
    """The electronic signature of a link and the data needed to verify it again.

    Personal data minimisation (GDPR): only the signer's name and country are
    stored as separate fields. The personal identification code is contained in
    the certificate, which is required for verification, but it is never stored
    separately or displayed.
    """

    __tablename__ = "signatures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    link_id: Mapped[int] = mapped_column(
        ForeignKey("links.id", ondelete="CASCADE"), unique=True, nullable=False
    )

    provider: Mapped[str] = mapped_column(String(30), nullable=False)  # e.g. "smart_id"

    # "raw-pss" (payload v1, signature value only) or "jades" (ETSI TS 119 182-1)
    signature_format: Mapped[str] = mapped_column(
        String(20), default="jades", server_default="raw-pss", nullable=False
    )
    # Complete, self-contained JAdES signature (JWS JSON) for signature_format "jades"
    jades: Mapped[str | None] = mapped_column(Text, nullable=True)
    # JAdES baseline level reached: B-B, B-T (time-stamped) or B-LT (+ certificates and OCSP)
    jades_level: Mapped[str | None] = mapped_column(String(10), nullable=True)

    # Exact UTF-8 text that was signed (canonical JSON)
    signed_payload: Mapped[str] = mapped_column(Text, nullable=False)

    signature_value: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    signature_algorithm: Mapped[str] = mapped_column(String(30), nullable=False)
    algorithm_parameters: Mapped[dict] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )

    certificate: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # DER
    certificate_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    certificate_issuer: Mapped[str | None] = mapped_column(String(200), nullable=True)
    certificate_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    signer_name: Mapped[str] = mapped_column(String(200), nullable=False)
    signer_country: Mapped[str | None] = mapped_column(String(2), nullable=True)

    signed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    link: Mapped["Link"] = relationship(back_populates="signature")

    def __repr__(self) -> str:
        return f"<Signature link_id={self.link_id} provider={self.provider!r}>"
