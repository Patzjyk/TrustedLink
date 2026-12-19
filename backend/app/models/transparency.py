from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.database.base import Base, UTCDateTime


class LogEntry(Base):
    """One leaf of the public append-only transparency log (one signed link).

    Rows are only ever inserted; index is the leaf position in the Merkle tree.
    """

    __tablename__ = "log_entries"

    index: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    link_id: Mapped[int] = mapped_column(ForeignKey("links.id", ondelete="RESTRICT"), unique=True, nullable=False)
    leaf_input: Mapped[str] = mapped_column(Text, nullable=False)  # canonical JSON, see transparency_log.py
    leaf_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    logged_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class TreeHead(Base):
    """Signed tree head (STH): the log's commitment to its first tree_size entries."""

    __tablename__ = "tree_heads"

    tree_size: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    root_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    timestamp: Mapped[str] = mapped_column(String(20), nullable=False)  # YYYY-MM-DDThh:mm:ssZ
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # Ed25519 over the STH bytes
    tsa_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # RFC 3161 over the STH bytes
