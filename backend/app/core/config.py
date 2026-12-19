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

    # Smart-ID Relying Party API v3. The defaults point to the public DEMO
    # environment of SK ID Solutions, which accepts only test accounts.
    SMART_ID_BASE_URL: str = "https://sid.demo.sk.ee/smart-id-rp/v3"
    SMART_ID_RELYING_PARTY_UUID: str = "00000000-0000-4000-8000-000000000000"
    SMART_ID_RELYING_PARTY_NAME: str = "DEMO"

    # RFC 3161 time-stamping authority used to raise signatures to JAdES B-T/B-LT.
    # Default: SK ID Solutions DEMO TSA (test only). In production use a
    # qualified TSA listed in an EU Trusted List. Empty string disables it.
    TSA_URL: str = "http://tsa.demo.sk.ee/tsa"

    # EU Trusted Lists used as trust anchors (ETSI TS 119 612). The LOTL
    # signature is checked against the pinned certificate file. Default: the
    # Estonian TEST list that contains the Smart-ID DEMO CAs (not legally valid).
    # Production: TRUSTED_LISTS_LOTL=https://ec.europa.eu/tools/lotl/eu-lotl.xml
    # with the LOTL signing certificates published in the Official Journal.
    # Empty TRUSTED_LISTS_LOTL disables the check.
    TRUSTED_LISTS_LOTL: str = "https://open-eid.github.io/test-TL/tl-mp-test-EE.xml"
    TRUSTED_LISTS_LOTL_SIGNER: str = "tools/trust/open-eid-test-lotl-signer.crt"
    TRUSTED_LISTS_TERRITORIES: str = ""  # e.g. "EE,LV,LT"; empty = all

    # Ed25519 key that signs the transparency log's tree heads (PEM, PKCS#8).
    # Generated on first use if the file does not exist. Keep it secret; publish
    # the public key (GET /api/v1/log/key) so monitors can pin it.
    LOG_SIGNING_KEY: str = "var/log-signing-key.pem"

    # One-page demonstration (demo.py). Never enable in production.
    DEMO_MODE: bool = False
    DEMO_PROVIDER: str = "smart_id"  # "smart_id" (Smart-ID DEMO) or "simulated" (no network)
    DEMO_VERIFIER_URL: str = "http://127.0.0.1:8001"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
