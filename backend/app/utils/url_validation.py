"""Validation and normalisation of destination URLs submitted for shortening.

This module performs checks that do not require network access:

* only absolute http/https URLs are accepted;
* credentials in the URL (https://user:pass@host) are rejected, because
  they are commonly used to disguise the real host;
* hosts that point to the local machine or to private/internal networks
  are rejected (basic SSRF protection, see thesis section 3.3);
* obfuscated IP addresses such as http://2130706433 or http://0x7f.1
  are rejected;
* scheme and host are normalised to lower case (RFC 3986, section 6.2.2.1).

DNS resolution of the host name is NOT performed here. It belongs to the
destination security assessment, which must also re-check the resolved IP
address before any server-side request is made.
"""
import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain"}
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


class InvalidURLError(ValueError):
    """Raised when a submitted URL is not acceptable for shortening."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason  # short machine-readable code, e.g. "private_address"
        self.message = message


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the IP address if *host* is any form of IP literal, otherwise None."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # inet_aton also accepts legacy notations: 2130706433, 0x7f.1, 0177.0.0.1, 127.1
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


def validate_and_normalize_url(raw_url: str) -> str:
    """Validate *raw_url* and return its normalised form.

    Raises InvalidURLError with a reason code if the URL is not acceptable.
    """
    if raw_url is None:
        raise InvalidURLError("empty", "URL is required.")

    url = raw_url.strip()
    if not url:
        raise InvalidURLError("empty", "URL is required.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidURLError("too_long", f"URL must not exceed {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise InvalidURLError("invalid_characters", "URL must not contain spaces or control characters.")

    try:
        parts = urlsplit(url)
        port = parts.port  # raises ValueError for an invalid port
    except ValueError:
        raise InvalidURLError("malformed", "URL is malformed.")

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidURLError("unsupported_scheme", "Only http and https URLs are allowed.")

    if parts.username is not None or parts.password is not None:
        raise InvalidURLError("credentials_in_url", "URLs containing user names or passwords are not allowed.")

    host = parts.hostname  # already lower-case, without brackets for IPv6
    if not host:
        raise InvalidURLError("missing_host", "URL must contain a host name.")
    host = host.rstrip(".")

    ip = _parse_ip_literal(host)
    if ip is not None:
        if str(ip) != host and not (ip.version == 6 and ":" in host):
            raise InvalidURLError("obfuscated_ip", "Obfuscated IP addresses are not allowed.")
        if not ip.is_global:
            raise InvalidURLError("private_address", "URLs pointing to local or private networks are not allowed.")
        host_for_url = f"[{ip.compressed}]" if ip.version == 6 else str(ip)
    else:
        if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_HOST_SUFFIXES):
            raise InvalidURLError("private_address", "URLs pointing to local or private networks are not allowed.")
        if "." not in host:
            raise InvalidURLError("invalid_host", "Host name must be a fully qualified domain name.")
        try:
            host_for_url = host.encode("idna").decode("ascii")  # internationalised names -> xn--...
        except UnicodeError:
            raise InvalidURLError("invalid_host", "Host name is not valid.")

    netloc = host_for_url if port is None else f"{host_for_url}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
