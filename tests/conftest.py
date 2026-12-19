"""Shared pytest fixtures.

Database tests run against a SEPARATE test database so that the
development database is never modified. Set TEST_DATABASE_URL, e.g.:

    TEST_DATABASE_URL=postgresql+psycopg://postgres:PASSWORD@localhost:5432/trustedlink_test

The value can also be placed in the .env file.
If TEST_DATABASE_URL is not set, database tests are skipped.
"""
import json
import os
from pathlib import Path

import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.app.database.base import Base
from backend.app.database.connection import CONNECT_ARGS
from backend.app.database.session import get_db
from backend.app.integrations.electronic_signature import get_signature_provider
from backend.app.main import app
import backend.app.models  # noqa: F401  (registers all models)
from backend.app.integrations.trust_services import get_trust_services
from tests.fake_trust_services import FakeTrustServices
from tests.fakes import FakeSignatureProvider

load_dotenv()


@pytest.fixture(scope="session")
def db_engine():
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set")
    engine = create_engine(url, connect_args=CONNECT_ARGS)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture()
def db(db_engine):
    """A session whose changes are rolled back after each test."""
    connection = db_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    yield session
    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture()
def signature_provider():
    """Simulated Smart-ID; change .outcome in a test to simulate other results."""
    return FakeSignatureProvider()


@pytest.fixture()
def trust_services():
    """Simulated TSA and OCSP responder; change .mode to simulate outages."""
    return FakeTrustServices()


@pytest.fixture()
def client(db, signature_provider, trust_services):
    """API client that uses the test database and the simulated signature and trust services."""
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_signature_provider] = lambda: signature_provider
    app.dependency_overrides[get_trust_services] = lambda: trust_services
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture(scope="session")
def smart_id_demo():
    """A real signing session recorded from the Smart-ID DEMO environment."""
    path = Path(__file__).parent / "fixtures" / "smart_id_demo_ok.json"
    return json.loads(path.read_text(encoding="utf-8"))
