from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import settings


# Every database session works in UTC, regardless of the time zone configured
# on the PostgreSQL server. The API therefore always returns UTC timestamps.
CONNECT_ARGS = {"options": "-c timezone=UTC"}
_IS_SQLITE = settings.DATABASE_URL.startswith("sqlite")

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    # SQLite is only used by the one-command demo (demo.py)
    connect_args={"check_same_thread": False} if _IS_SQLITE else CONNECT_ARGS,
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)
