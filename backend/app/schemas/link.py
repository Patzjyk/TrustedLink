from datetime import datetime

from pydantic import BaseModel, Field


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


class LinkResponse(BaseModel):
    """Public information about a shortened link."""

    short_code: str
    short_url: str
    original_url: str
    created_at: datetime
    expires_at: datetime | None


class ErrorResponse(BaseModel):
    reason: str
    message: str
