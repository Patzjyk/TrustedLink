"""Server-rendered HTML pages for link recipients.

The HTML lives in Jinja2 templates in this directory (base.html, preview.html,
message.html). Autoescaping is enabled for all templates, so every value
inserted into a page is HTML-escaped automatically (protection against
cross-site scripting). The pages contain no JavaScript, which allows a strict
Content-Security-Policy (see SECURITY_HEADERS).
"""
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from backend.app.services.link_verification import LinkVerification

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

PROVIDER_NAMES = {"smart_id": "Smart-ID"}

_INVALID_REASONS = {
    "link_modified_after_signing": "The link was changed after it was signed. The destination shown below "
                                   "may not be the one its creator approved.",
    "missing_signature": "The link has no electronic signature.",
    "signature_mismatch": "The electronic signature does not match the link data.",
    "certificate_not_qualified": "The link was not signed with a qualified electronic signature.",
    "untrusted_certificate": "The certificate issuer is not a qualified trust service provider in the EU trusted lists.",
}

_UNAVAILABLE_REASONS = {
    "expired": "This short link has expired and no longer redirects anywhere.",
    "disabled": "This short link has been disabled.",
    "pending_certificate": "This short link has not been signed by its creator yet.",
    "pending_signature": "This short link has not been signed by its creator yet.",
    "signing_failed": "This short link was not signed by its creator and cannot be used.",
    "legacy_unsigned": "This short link was created without an electronic signature and cannot be used.",
}

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent),
    autoescape=select_autoescape(["html"], default=True),
    undefined=StrictUndefined,  # a missing variable is an error, not an empty string
    trim_blocks=True,
    lstrip_blocks=True,
)


def _render(template: str, **context) -> str:
    return _env.get_template(template).render(**context)


def preview_page(short_code: str, original_url: str, verification: LinkVerification) -> str:
    """Page shown before redirection (FR-05, FR-08).

    The user sees the destination and the result of the signature verification
    (FR-03, FR-04) and decides whether to continue. A link whose signature is
    not valid cannot be followed.
    """
    return _render(
        "preview.html",
        title="Link preview" if verification.valid else "Untrusted link",
        short_code=short_code,
        url=original_url,
        host=urlsplit(original_url).hostname or "",
        v=verification,
        provider_name=PROVIDER_NAMES.get(verification.provider or "", verification.provider or ""),
        invalid_explanation=_INVALID_REASONS.get(
            verification.reason or "", "The electronic signature of this link could not be verified."
        ),
    )


def not_found_page() -> str:
    return _render(
        "message.html",
        title="Link not found",
        heading="Link not found",
        message="This short link does not exist. Check that it was copied correctly.",
    )


def unavailable_page(reason: str) -> str:
    return _render(
        "message.html",
        title="Link unavailable",
        heading="Link unavailable",
        message=_UNAVAILABLE_REASONS.get(reason, "This short link is not available."),
    )


def untrusted_redirect_page() -> str:
    return _render(
        "message.html",
        title="Untrusted link",
        heading="Redirect blocked",
        message="The electronic signature of this link is not valid, "
                "so TrustedLink does not redirect to its destination.",
    )
