from backend.app.core.config import Settings


def test_database_url_is_read_from_environment(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pw@localhost:5432/db")
    settings = Settings(_env_file=None)
    assert settings.DATABASE_URL == "postgresql+psycopg://user:pw@localhost:5432/db"
