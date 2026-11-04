import pytest

from backend.app.utils.identifiers import ALPHABET, DEFAULT_LENGTH, generate_short_code


def test_default_length_and_alphabet():
    code = generate_short_code()
    assert len(code) == DEFAULT_LENGTH
    assert set(code) <= set(ALPHABET)


def test_codes_are_not_repeated():
    codes = {generate_short_code() for _ in range(10_000)}
    assert len(codes) == 10_000


def test_too_short_length_is_refused():
    with pytest.raises(ValueError):
        generate_short_code(4)
