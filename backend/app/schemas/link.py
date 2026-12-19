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
    trusted_list_checked: bool = False
    trusted_list_service: str | None = Field(
        None, description="Qualified CA service in the EU trusted list that issued the signer certificate")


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
    verification_code: str | None = Field(
        None,
        description="Show this code to the signer. It must match the code in the Smart-ID app. "
                    "Null while the signer is still choosing the certificate; then read it from the status URL.",
    )
    status_url: str


class SigningStatusResponse(BaseModel):
    short_code: str
    status: str  # pending_certificate, pending_signature, active, signing_failed, legacy_unsigned
    failure_reason: str | None = None
    verification_code: str | None = Field(None, description="Shown to the signer while status is pending_signature")
    link: LinkResponse | None = None


class ErrorResponse(BaseModel):
    reason: str
    message: str


class EvidenceSignature(BaseModel):
    algorithm: str = Field(..., examples=["rsassa-pss"])
    parameters: dict = Field(..., description="RFC 8017 RSASSA-PSS parameters")
    value_b64: str = Field(..., description="Signature value, base64")


class EvidenceCertificate(BaseModel):
    der_b64: str = Field(..., description="Signer certificate, DER encoded, base64")
    level: str | None = Field(None, description="Certificate level reported by the provider")


class EvidenceResponse(BaseModel):
    """Everything needed to verify a link WITHOUT trusting the TrustedLink service.

    An independent verifier (e.g. tools/verify_link.py, or the EU DSS validator
    for the "jades" member) recomputes the checks from these bytes alone: the
    service is only a courier of the evidence.

    format "trustedlink-evidence/2": new links; "jades" holds the complete
    self-contained JAdES signature (ETSI TS 119 182-1).
    format "trustedlink-evidence/1": links signed before JAdES (raw RSASSA-PSS).
    """

    format: str = Field(..., description="trustedlink-evidence/2 (JAdES) or trustedlink-evidence/1 (raw)")
    short_code: str
    short_url: str
    provider: str
    signed_at: datetime = Field(..., description="Time the service received the signature (service's claim)")
    signed_payload_b64: str = Field(..., description="Exact link data the creator signed (canonical JSON), base64")
    signed_payload: dict = Field(..., description="Decoded copy of signed_payload_b64, for convenience only")
    jades: dict | None = Field(None, description="Complete JAdES signature (JWS JSON serialisation)")
    jades_level: str | None = Field(None, description="B-B, B-T (RFC 3161 time-stamp) or B-LT (+ certificates and OCSP)")
    log: dict | None = Field(None, description="Inclusion proof in the public transparency log and the signed tree head")
    signature: EvidenceSignature | None = None
    certificate: EvidenceCertificate
