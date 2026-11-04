from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "TrustedLink API"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = True

    # PostgreSQL connection string, e.g.
    # postgresql+psycopg://postgres:PASSWORD@localhost:5432/trustedlink_db
    DATABASE_URL: str

    # Address at which short links are published, used to build short URLs
    PUBLIC_BASE_URL: str = "http://127.0.0.1:8000"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
