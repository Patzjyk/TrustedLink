from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.database.session import get_db
from backend.app.integrations.electronic_signature import get_signature_provider
from backend.app.integrations.electronic_signature.provider import (
    SignatureProvider,
    SignatureProviderError,
    SignerIdentity,
)
from backend.app.models import Link, LinkStatus
from backend.app.schemas.link import (
    ErrorResponse,
    LinkCreate,
    LinkCreatedResponse,
    LinkResponse,
    SignerResponse,
    SigningStatusResponse,
    VerificationResponse,
)
from backend.app.services.url_shortener import (
    LinkNotFoundError,
    LinkUnavailableError,
    SigningStartError,
    create_link,
    get_available_link,
    update_signing_status,
)
from backend.app.services.link_verification import verify_link
from backend.app.utils.url_validation import InvalidURLError

router = APIRouter(prefix="/links", tags=["Links"])

SHORT_CODE_PATTERN = r"^[A-Za-z0-9]{6,16}$"
MAX_STATUS_WAIT_SECONDS = 20

# Signing errors caused by the request (the signer), not by the service
_SIGNER_ERRORS = {"signer_not_found", "no_suitable_account", "unsupported_country", "signer_action_required"}
_UNAVAILABLE_ERRORS = {"provider_unavailable", "provider_maintenance"}


def _error(status_code: int, reason: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"reason": reason, "message": message})


def _provider_error(error) -> HTTPException:
    if error.reason in _SIGNER_ERRORS:
        return _error(422, error.reason, error.message)
    if error.reason in _UNAVAILABLE_ERRORS:
        return _error(503, error.reason, error.message)
    return _error(502, error.reason, error.message)


def to_response(link: Link) -> LinkResponse:
    # The signature is verified on every request; signer data comes from the certificate.
    verification = verify_link(link)
    signer = None
    if verification.valid:
        signer = SignerResponse(name=verification.signer_name, country=verification.signer_country)
    return LinkResponse(
        short_code=link.short_code,
        short_url=f"{settings.PUBLIC_BASE_URL.rstrip('/')}/{link.short_code}",
        original_url=link.original_url,
        created_at=link.created_at,
        expires_at=link.expires_at,
        signer=signer,
        verification=VerificationResponse(
            signature_valid=verification.valid,
            reason=verification.reason,
            qualified=verification.qualified,
            test_certificate=verification.test_certificate,
            provider=verification.provider,
            signed_at=verification.signed_at,
            certificate_issuer=verification.certificate_issuer,
        ),
    )


@router.post(
    "",
    response_model=LinkCreatedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        422: {"model": ErrorResponse, "description": "The URL or the signer is not acceptable"},
        502: {"model": ErrorResponse, "description": "The signature provider returned an error"},
        503: {"model": ErrorResponse, "description": "The signature provider is unavailable"},
    },
    summary="Create a shortened link and start its signing (FR-01, FR-02)",
)
def create_short_link(
    payload: LinkCreate,
    db: Session = Depends(get_db),
    provider: SignatureProvider = Depends(get_signature_provider),
):
    try:
        signer = SignerIdentity(payload.signer.country, payload.signer.personal_code)
    except ValueError as error:
        raise _error(422, "invalid_signer", str(error))
    try:
        link, verification_code = create_link(db, provider, payload.url, signer, payload.expires_in_days)
    except InvalidURLError as error:
        raise _error(422, error.reason, error.message)
    except SigningStartError as error:
        raise _provider_error(error)
    return LinkCreatedResponse(
        short_code=link.short_code,
        status=link.status,
        verification_code=verification_code,
        status_url=f"/api/v1/links/{link.short_code}/signing-status",
    )


@router.get(
    "/{short_code}/signing-status",
    response_model=SigningStatusResponse,
    responses={404: {"description": "Link not found"}, 503: {"model": ErrorResponse}},
    summary="Check whether the link has been signed (FR-02, FR-03)",
)
def get_signing_status(
    short_code: str = Path(pattern=SHORT_CODE_PATTERN),
    wait: int = Query(0, ge=0, le=MAX_STATUS_WAIT_SECONDS, description="Seconds to wait for a pending signature"),
    db: Session = Depends(get_db),
    provider: SignatureProvider = Depends(get_signature_provider),
):
    try:
        link = update_signing_status(db, provider, short_code, wait_seconds=wait)
    except LinkNotFoundError:
        raise _error(404, "not_found", "Link not found.")
    except SignatureProviderError as error:
        raise _provider_error(error)
    return SigningStatusResponse(
        short_code=link.short_code,
        status=link.status,
        failure_reason=link.signing_failure_reason,
        link=to_response(link) if link.status == LinkStatus.ACTIVE else None,
    )


@router.get(
    "/{short_code}",
    response_model=LinkResponse,
    responses={
        404: {"description": "Link not found"},
        409: {"description": "Link is not signed yet"},
        410: {"description": "Link expired, disabled or its signing failed"},
    },
    summary="Get information about an active link",
)
def get_short_link(
    short_code: str = Path(pattern=SHORT_CODE_PATTERN),
    db: Session = Depends(get_db),
):
    try:
        link = get_available_link(db, short_code)
    except LinkNotFoundError:
        raise _error(404, "not_found", "Link not found.")
    except LinkUnavailableError as error:
        code = 409 if error.reason == LinkStatus.PENDING_SIGNATURE else 410
        raise _error(code, error.reason, "Link is not available.")
    return to_response(link)
