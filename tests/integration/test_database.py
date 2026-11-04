from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.app.models import Link


def test_link_is_saved_with_defaults(db):
    link = Link(short_code="abc123", original_url="https://www.taltech.ee/")
    db.add(link)
    db.commit()

    saved = db.scalar(select(Link).where(Link.short_code == "abc123"))
    assert saved is not None
    assert saved.original_url == "https://www.taltech.ee/"
    assert saved.is_active is True
    assert saved.expires_at is None
    assert saved.created_at is not None
    assert saved.created_at.tzinfo is not None


def test_short_code_must_be_unique(db):
    db.add(Link(short_code="dup001", original_url="https://example.com/a"))
    db.commit()

    db.add(Link(short_code="dup001", original_url="https://example.com/b"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_expiration_date_is_stored(db):
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    db.add(Link(short_code="exp001", original_url="https://example.com", expires_at=expires))
    db.commit()

    saved = db.scalar(select(Link).where(Link.short_code == "exp001"))
    assert abs(saved.expires_at - expires) < timedelta(seconds=1)
