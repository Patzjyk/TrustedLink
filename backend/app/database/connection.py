from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import settings


# Every database session works in UTC, regardless of the time zone configured
# on the PostgreSQL server. The API therefore always returns UTC timestamps.
CONNECT_ARGS = {"options": "-c timezone=UTC"}

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    connect_args=CONNECT_ARGS
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)
