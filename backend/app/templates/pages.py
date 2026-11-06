"""Server-rendered HTML pages for link recipients.

Every value inserted into the HTML is escaped with html.escape() to prevent
cross-site scripting (XSS). The pages contain no JavaScript, which allows a
strict Content-Security-Policy (see SECURITY_HEADERS).
"""
from html import escape
from urllib.parse import urlsplit

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

_STYLE = """
body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #f4f6f8;
       color: #1d2733; margin: 0; padding: 32px 16px; }
main { max-width: 640px; margin: 0 auto; background: #fff; border-radius: 12px;
       padding: 28px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
h1 { font-size: 1.3rem; margin: 0 0 4px; }
.brand { color: #5b6876; font-size: .85rem; margin-bottom: 20px; }
.label { color: #5b6876; font-size: .85rem; margin: 18px 0 4px; }
.domain { font-size: 1.4rem; font-weight: 700; word-break: break-all; }
.url { font-family: ui-monospace, Consolas, monospace; background: #f4f6f8; border-radius: 8px;
       padding: 10px 12px; word-break: break-all; font-size: .9rem; }
.notice { background: #fff7e6; border: 1px solid #f2d39b; border-radius: 8px; padding: 10px 12px;
          margin-top: 20px; font-size: .9rem; }
.actions { display: flex; gap: 12px; margin-top: 24px; flex-wrap: wrap; }
.btn { display: inline-block; padding: 10px 18px; border-radius: 8px; text-decoration: none;
       font-weight: 600; }
.primary { background: #1f5fbf; color: #fff; }
.secondary { background: #e7ebef; color: #1d2733; }
"""


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta name=\"robots\" content=\"noindex\">"
        f"<title>{escape(title)} – TrustedLink</title><style>{_STYLE}</style></head>"
        f"<body><main><div class=\"brand\">TrustedLink</div>{body}</main></body></html>"
    )


def preview_page(short_code: str, original_url: str) -> str:
    """Page shown before redirection: the user sees the destination and decides (FR-05, FR-08)."""
    host = urlsplit(original_url).hostname or ""
    body = (
        "<h1>You are about to leave TrustedLink</h1>"
        "<div class=\"label\">Destination website</div>"
        f"<div class=\"domain\">{escape(host)}</div>"
        "<div class=\"label\">Full address</div>"
        f"<div class=\"url\">{escape(original_url)}</div>"
        "<div class=\"notice\">Signature and destination security checks are not available "
        "for this link yet. Continue only if you trust the destination.</div>"
        "<div class=\"actions\">"
        f"<a class=\"btn primary\" href=\"/{escape(short_code, quote=True)}/go\" rel=\"nofollow\">Continue to {escape(host)}</a>"
        "<a class=\"btn secondary\" href=\"/\">Cancel</a>"
        "</div>"
    )
    return _page("Link preview", body)


def not_found_page() -> str:
    return _page(
        "Link not found",
        "<h1>Link not found</h1><p>This short link does not exist. Check that it was copied correctly.</p>",
    )


def unavailable_page(reason: str) -> str:
    text = {
        "expired": "This short link has expired and no longer redirects anywhere.",
        "disabled": "This short link has been disabled.",
        "pending_signature": "This short link has not been signed by its creator yet.",
        "signing_failed": "This short link was not signed by its creator and cannot be used.",
        "legacy_unsigned": "This short link was created without an electronic signature and cannot be used.",
    }.get(reason, "This short link is not available.")
    return _page("Link unavailable", f"<h1>Link unavailable</h1><p>{escape(text)}</p>")
