"""EU Trusted Lists as the trust anchor of the service (eIDAS Art. 22).

The service does not decide by itself which certificate issuers are trusted:
it loads the List of Trusted Lists configured in the settings (signature
checked against a pinned certificate), follows it to the national lists
(each signature checked against the certificates the LOTL names) and accepts
a signer only if the issuing CA is a qualified service ("CA/QC") with status
"granted" at signing time.

The lists are loaded in a background thread at start-up and refreshed daily.
Until they are available, verification reports that the trusted list was not
checked instead of blocking every request.
"""
import logging
import threading
import time
from pathlib import Path

from backend.app.core.config import settings
from tools import trusted_lists as tl

log = logging.getLogger(__name__)
REFRESH_SECONDS = 24 * 3600
_ROOT = Path(__file__).resolve().parents[3]

_lock = threading.Lock()
_current: tl.TrustedLists | None = None
_loaded_at = 0.0
_loading = False


def _signer_path() -> str:
    path = Path(settings.TRUSTED_LISTS_LOTL_SIGNER)
    return str(path if path.is_absolute() else _ROOT / path)


def load_now() -> tl.TrustedLists | None:
    global _current, _loaded_at, _loading
    try:
        territories = {t.strip() for t in settings.TRUSTED_LISTS_TERRITORIES.split(",") if t.strip()} or None
        lists = tl.load_lotl(settings.TRUSTED_LISTS_LOTL, tl.load_certificates(_signer_path()), territories)
        with _lock:
            _current, _loaded_at = lists, time.monotonic()
        log.info("Trusted lists loaded: %s", "; ".join(lists.sources))
    except Exception as error:  # noqa: BLE001 - keep the previous lists on any failure
        log.warning("Trusted lists could not be loaded: %s", error)
    finally:
        _loading = False
    return _current


def current() -> tl.TrustedLists | None:
    """The loaded trusted lists, or None (not configured or not loaded yet)."""
    global _loading
    if not settings.TRUSTED_LISTS_LOTL:
        return _current
    if (_current is None or time.monotonic() - _loaded_at > REFRESH_SECONDS) and not _loading:
        _loading = True
        threading.Thread(target=load_now, daemon=True).start()
    return _current


def set_trusted_lists(lists: tl.TrustedLists | None) -> None:
    """Replace the loaded lists (used by tests and by offline deployments)."""
    global _current, _loaded_at
    with _lock:
        _current, _loaded_at = lists, time.monotonic()
