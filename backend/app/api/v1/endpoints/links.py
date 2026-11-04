from fastapi import APIRouter, Depends, HTTPException, Path, status
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.database.session import get_db
from backend.app.models import Link
from backend.app.schemas.link import ErrorResponse, LinkCreate, LinkResponse
from backend.app.services.url_shortener import (
    LinkNotFoundError,
    LinkUnavailableError,
    create_link,
    get_available_link,
)
from backend.app.utils.url_validation import InvalidURLError

router = APIRouter(prefix="/links", tags=["Links"])

SHORT_CODE_PATTERN = r"^[A-Za-z0-9]{6,16}$"


def to_response(link: Link) -> LinkResponse:
    return LinkResponse(
        short_code=link.short_code,
        short_url=f"{settings.PUBLIC_BASE_URL.rstrip('/')}/{link.short_code}",
        original_url=link.original_url,
        created_at=link.created_at,
        expires_at=link.expires_at,
    )


@router.post(
    "",
    response_model=LinkResponse,
    status_code=status.HTTP_201_CREATED,
    responses={422: {"model": ErrorResponse, "description": "The URL is not acceptable"}},
    summary="Create a shortened link (FR-01)",
)
def create_short_link(payload: LinkCreate, db: Session = Depends(get_db)):
    try:
        link = create_link(db, payload.url, payload.expires_in_days)
    except InvalidURLError as error:
        raise HTTPException(
            status_code=422,
            detail={"reason": error.reason, "message": error.message},
        )
    return to_response(link)


@router.get(
    "/{short_code}",
    response_model=LinkResponse,
    responses={404: {"description": "Link not found"}, 410: {"description": "Link expired or disabled"}},
    summary="Get information about a shortened link",
)
def get_short_link(
    short_code: str = Path(pattern=SHORT_CODE_PATTERN),
    db: Session = Depends(get_db),
):
    try:
        link = get_available_link(db, short_code)
    except LinkNotFoundError:
        raise HTTPException(status_code=404, detail={"reason": "not_found", "message": "Link not found."})
    except LinkUnavailableError as error:
        raise HTTPException(status_code=410, detail={"reason": error.reason, "message": f"Link is {error.reason}."})
    return to_response(link)
