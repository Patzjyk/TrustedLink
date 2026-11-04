from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.database.base import Base


class Link(Base):
    """A shortened link and the destination URL it points to (FR-01).

    Signature, certificate and destination assessment data are stored
    in separate tables that will be added in later steps.
    """

    __tablename__ = "links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    # Random identifier used in the short URL, e.g. /aB3dE9xQ
    short_code: Mapped[str] = mapped_column(
        String(16), unique=True, index=True, nullable=False
    )

    # Destination URL exactly as it will be signed and redirected to
    original_url: Mapped[str] = mapped_column(Text, nullable=False)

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

    def __repr__(self) -> str:
        return f"<Link short_code={self.short_code!r}>"
