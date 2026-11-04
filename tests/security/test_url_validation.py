import pytest

from backend.app.utils.url_validation import InvalidURLError, validate_and_normalize_url


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://www.taltech.ee/", "https://www.taltech.ee/"),
        ("  https://www.taltech.ee/  ", "https://www.taltech.ee/"),
        ("HTTPS://WWW.Example.COM/Path?Q=1#Top", "https://www.example.com/Path?Q=1#Top"),
        ("http://example.com", "http://example.com/"),
        ("https://example.com:8443/a", "https://example.com:8443/a"),
        ("https://bücher.de/", "https://xn--bcher-kva.de/"),
        ("https://8.8.8.8/dns", "https://8.8.8.8/dns"),
        ("https://[2001:4860:4860::8888]/", "https://[2001:4860:4860::8888]/"),
    ],
)
def test_valid_urls_are_normalized(raw, expected):
    assert validate_and_normalize_url(raw) == expected


@pytest.mark.parametrize(
    "raw, reason",
    [
        ("", "empty"),
        ("   ", "empty"),
        ("https://example.com/" + "a" * 2100, "too_long"),
        ("https://exa mple.com/", "invalid_characters"),
        ("https://example.com/\x00", "invalid_characters"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("ftp://example.com/file", "unsupported_scheme"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("data:text/html,<h1>x</h1>", "unsupported_scheme"),
        ("example.com", "unsupported_scheme"),
        ("https://", "missing_host"),
        ("https://user:pass@example.com/", "credentials_in_url"),
        ("https://www.bank.ee@evil.example/", "credentials_in_url"),
        ("https://example.com:99999/", "malformed"),
        ("https://intranet/", "invalid_host"),
    ],
)
def test_invalid_urls_are_rejected(raw, reason):
    with pytest.raises(InvalidURLError) as exc:
        validate_and_normalize_url(raw)
    assert exc.value.reason == reason


@pytest.mark.parametrize(
    "raw",
    [
        "http://localhost/admin",
        "http://LOCALHOST:8000/",
        "http://api.localhost/",
        "http://printer.local/",
        "http://db.internal/",
        "http://127.0.0.1/",
        "http://10.0.0.5/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata service
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
    ],
)
def test_local_and_private_addresses_are_rejected(raw):
    with pytest.raises(InvalidURLError) as exc:
        validate_and_normalize_url(raw)
    assert exc.value.reason == "private_address"


@pytest.mark.parametrize(
    "raw",
    [
        "http://2130706433/",       # 127.0.0.1 as a decimal number
        "http://0x7f000001/",       # hexadecimal
        "http://0177.0.0.1/",       # octal
        "http://127.1/",            # shortened form
        "http://0x7f.0.0.1/",
    ],
)
def test_obfuscated_ip_addresses_are_rejected(raw):
    with pytest.raises(InvalidURLError) as exc:
        validate_and_normalize_url(raw)
    assert exc.value.reason == "obfuscated_ip"
