"""Generation of short link identifiers.

Identifiers are random (not sequential) so that existing links cannot be
discovered by enumerating codes (URL enumeration threat, thesis 2.8.2).
"""
import secrets
import string

ALPHABET = string.ascii_letters + string.digits  # 62 characters
DEFAULT_LENGTH = 8  # 62**8 ~ 2.2 * 10**14 possible codes


def generate_short_code(length: int = DEFAULT_LENGTH) -> str:
    """Return a cryptographically random short code."""
    if length < 6:
        raise ValueError("Short code length must be at least 6 characters.")
    return "".join(secrets.choice(ALPHABET) for _ in range(length))
