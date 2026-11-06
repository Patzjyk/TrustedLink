from datetime import datetime

from pydantic import BaseModel, Field


class SignerInput(BaseModel):
    """Who will sign the link with Smart-ID."""

    country: str = Field(..., pattern=r"^[A-Za-z]{2}$", examples=["EE"], description="ISO 3166 country code")
    personal_code: str = Field(
        ...,
        pattern=r"^[0-9A-Za-z-]{6,30}$",
        examples=["40504040001"],
        description="National personal identification code (40504040001 is a Smart-ID DEMO test account)",
    )


class LinkCreate(BaseModel):
    """Request body for creating a shortened link."""

    url: str = Field(
        ...,
        max_length=4096,
        description="Destination URL (http or https).",
        examples=["https://www.taltech.ee/"],
    )
    expires_in_days: int | None = Field(
        default=None,
        ge=1,
        le=365,
        description="Optional link lifetime in days (FR-09). Omit for no expiration.",
    )
    signer: SignerInput


class SignerResponse(BaseModel):
    name: str
    country: str | None


class VerificationResponse(BaseModel):
    """Result of verifying the link's electronic signature at request time."""

    signature_valid: bool
    reason: str | None = None
    qualified: bool = False
    test_certificate: bool = False
    provider: str | None = None
    signed_at: datetime | None = None
    certificate_issuer: str | None = None


class LinkResponse(BaseModel):
    """Public information about an active (signed) link."""

    short_code: str
    short_url: str
    original_url: str
    created_at: datetime
    expires_at: datetime | None
    signer: SignerResponse | None
    verification: VerificationResponse


class LinkCreatedResponse(BaseModel):
    """Returned after a link was created and signing has started."""

    short_code: str
    status: str
    verification_code: str = Field(
        ..., description="Show this code to the signer. It must match the code in the Smart-ID app."
    )
    status_url: str


class SigningStatusResponse(BaseModel):
    short_code: str
    status: str  # pending_signature, active, signing_failed, legacy_unsigned
    failure_reason: str | None = None
    link: LinkResponse | None = None


class ErrorResponse(BaseModel):
    reason: str
    message: str
