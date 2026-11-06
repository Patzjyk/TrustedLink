"""Public short-link routes: preview page and user-controlled redirection.

GET /{code}     -> preview page showing the destination (no automatic redirect)
GET /{code}/go  -> redirect, used only after the user clicks "Continue"

Both routes read the destination from the same database record and verify
the link's electronic signature on every request, so the destination shown to
the user is always the signed one the user is redirected to.
"""
import re

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from backend.app.api.v1.endpoints.links import SHORT_CODE_PATTERN
from backend.app.database.session import get_db
from backend.app.services.url_shortener import (
    LinkNotFoundError,
    LinkUnavailableError,
    get_available_link,
)
from backend.app.services.link_verification import verify_link
from backend.app.templates.pages import (
    SECURITY_HEADERS,
    not_found_page,
    preview_page,
    unavailable_page,
    untrusted_redirect_page,
)

router = APIRouter(tags=["Redirect"])


def _valid_code(short_code: str) -> bool:
    # Invalid codes get the same "not found" page instead of a validation error.
    return re.fullmatch(SHORT_CODE_PATTERN, short_code) is not None


def _html(content: str, status_code: int = 200) -> HTMLResponse:
    return HTMLResponse(content=content, status_code=status_code, headers=SECURITY_HEADERS)


_HTML = {"text/html": {}}


@router.get(
    "/{short_code}",
    response_class=HTMLResponse,
    summary="Preview page (FR-05)",
    description="HTML page for the link recipient: destination, signer and signature "
                "verification result. Never redirects automatically.",
    responses={
        200: {"description": "Preview page (signature valid or not)"},
        404: {"description": "Link not found page", "content": _HTML},
        410: {"description": "Link expired, disabled, not signed or signing failed", "content": _HTML},
    },
)
def preview(short_code: str, db: Session = Depends(get_db)):
    if not _valid_code(short_code):
        return _html(not_found_page(), 404)
    try:
        link = get_available_link(db, short_code)
    except LinkNotFoundError:
        return _html(not_found_page(), 404)
    except LinkUnavailableError as error:
        return _html(unavailable_page(error.reason), 410)
    return _html(preview_page(link.short_code, link.original_url, verify_link(link)))


@router.get(
    "/{short_code}/go",
    response_class=RedirectResponse,
    status_code=302,
    summary="User-confirmed redirect (FR-08)",
    description="Followed when the recipient clicks \"Continue\" on the preview page. "
                "Redirects only if the link is active and its signature is valid.",
    responses={
        302: {"description": "Redirect to the signed destination URL (Location header)"},
        404: {"description": "Link not found page", "content": _HTML},
        409: {"description": "Signature is not valid; redirect blocked", "content": _HTML},
        410: {"description": "Link expired, disabled, not signed or signing failed", "content": _HTML},
    },
)
def go(short_code: str, db: Session = Depends(get_db)):
    if not _valid_code(short_code):
        return _html(not_found_page(), 404)
    try:
        link = get_available_link(db, short_code)
    except LinkNotFoundError:
        return _html(not_found_page(), 404)
    except LinkUnavailableError as error:
        return _html(unavailable_page(error.reason), 410)
    if not verify_link(link).valid:
        return _html(untrusted_redirect_page(), 409)
    # 302 + no-store: browsers must not cache the redirect, otherwise the
    # preview page (and later the verification results) could be bypassed.
    return RedirectResponse(
        url=link.original_url,
        status_code=302,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )
