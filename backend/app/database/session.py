from collections.abc import Generator

from sqlalchemy.orm import Session

from backend.app.database.connection import SessionLocal


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that provides a database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
