"""JAdES baseline B signatures for links (ETSI TS 119 182-1).

Why JAdES instead of a raw RSASSA-PSS value
-------------------------------------------
A raw signature value is meaningful only together with TrustedLink's database
(which bytes were signed, with which parameters, by which certificate). A
JAdES signature is a self-contained, standardised JSON file: the signed link
data, the signing certificate and the reference to it are all inside and
protected by the signature. Anyone can validate it with any eIDAS-conformant
validator (e.g. the European Commission's DSS) without TrustedLink existing.

Format used (JWS JSON flattened serialisation, attached payload):

    {
      "payload":   BASE64URL(canonical link JSON, see signed_payload.py),
      "protected": BASE64URL({"alg": "PS512", "cty": ..., "typ": ...,
                              "x5t#S256": ..., "x5c": [...],
                              "iat": <claimed signing time, NumericDate>, "crit": ["iat"]}),
      "signature": BASE64URL(RSASSA-PSS/SHA-512 over ASCII(protected "." payload))
    }

PS512 (RFC 7518) is RSASSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte salt,
exactly what Smart-ID produces, so the value returned by Smart-ID is used as
the JWS signature unchanged. The "header" member with "etsiU" is reserved for
the unsigned properties added in later levels (B-T timestamp, B-LT values).

Claimed signing time: ETSI TS 119 182-1 V1.2.1 requires the "iat" header for
signatures produced from 2025-07-15 ("sigT" is obsolete); the EU DSS validator
classifies a signature carrying only "sigT" as non-ETSI JSON. Verification
still accepts "sigT" for interoperability with older signatures.
"""
import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ALGORITHM = "PS512"
CONTENT_TYPE = "application/json"
JOSE_TYPE = "jose+json"
PSS_SHA512_PARAMETERS = {
    "hashAlgorithm": "SHA-512",
    "maskGenAlgorithm": {"algorithm": "id-mgf1", "parameters": {"hashAlgorithm": "SHA-512"}},
    "saltLength": 64,
    "trailerField": "0xbc",
}
MIN_RSA_KEY_SIZE = 2048


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text:
        raise ValueError("invalid base64url value")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def protected_header(certificate_der: bytes, signing_time: datetime) -> str:
    """Return the BASE64URL-encoded protected header for *certificate_der*."""
    header = {
        "alg": ALGORITHM,
        "cty": CONTENT_TYPE,
        "typ": JOSE_TYPE,
        "x5t#S256": b64url(hashlib.sha256(certificate_der).digest()),
        "x5c": [base64.b64encode(certificate_der).decode("ascii")],
        "iat": int(signing_time.timestamp()),
        "crit": ["iat"],
    }
    return b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def signing_input(protected_b64: str, payload: bytes) -> bytes:
    """The exact bytes the signer signs (RFC 7515, section 5.1)."""
    return f"{protected_b64}.{b64url(payload)}".encode("ascii")


def assemble(protected_b64: str, payload: bytes, signature_value: bytes) -> dict:
    return {"payload": b64url(payload), "protected": protected_b64, "signature": b64url(signature_value)}


def dumps(document: dict) -> str:
    return json.dumps(document, separators=(",", ":"), sort_keys=True)


def claimed_signing_time(header: dict) -> datetime:
    if "iat" in header:
        if not isinstance(header["iat"], int) or isinstance(header["iat"], bool):
            raise ValueError("iat must be an integer NumericDate")
        return datetime.fromtimestamp(header["iat"], tz=timezone.utc)
    return datetime.strptime(header["sigT"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class JadesVerification:
    valid: bool
    reason: str | None = None
    payload: bytes | None = None
    certificate_der: bytes | None = None
    signing_time: datetime | None = None
    signature_value: bytes | None = None


def verify(document: dict | str) -> JadesVerification:
    """Verify a JAdES-B-B signature produced by this module (any level >= B-B)."""
    try:
        if isinstance(document, str):
            document = json.loads(document)
        protected_b64 = document["protected"]
        header = json.loads(b64url_decode(protected_b64))
        payload = b64url_decode(document["payload"])
        signature_value = b64url_decode(document["signature"])
    except (KeyError, TypeError, ValueError):
        return JadesVerification(False, "malformed_signature")

    if header.get("alg") != ALGORITHM:
        return JadesVerification(False, "unsupported_algorithm")
    crit = header.get("crit") or []
    if not set(crit) <= {"iat", "sigT"} or ("iat" in header) == ("sigT" in header):
        return JadesVerification(False, "malformed_signature")
    try:
        certificate_der = base64.b64decode(header["x5c"][0], validate=True)
        certificate = x509.load_der_x509_certificate(certificate_der)
        signing_time = claimed_signing_time(header)
    except (KeyError, IndexError, TypeError, ValueError, OverflowError):
        return JadesVerification(False, "malformed_signature")
    # Signing certificate protection: the signed header must reference this certificate
    if header.get("x5t#S256") != b64url(hashlib.sha256(certificate_der).digest()):
        return JadesVerification(False, "certificate_reference_mismatch")

    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < MIN_RSA_KEY_SIZE:
        return JadesVerification(False, "unsupported_key")
    try:
        public_key.verify(
            signature_value,
            signing_input(protected_b64, payload),
            padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
            hashes.SHA512(),
        )
    except InvalidSignature:
        return JadesVerification(False, "signature_mismatch")
    return JadesVerification(True, None, payload, certificate_der, signing_time, signature_value)


# ---------------------------------------------------------------------------
# Unsigned properties (etsiU): baseline T (signature time-stamp) and LT
# (certificate and revocation values). Each etsiU element is a BASE64URL-encoded
# JSON object with exactly one member (ETSI TS 119 182-1, 5.3).
# ---------------------------------------------------------------------------

def unsigned_properties(document: dict) -> list[dict]:
    result = []
    for item in (document.get("header") or {}).get("etsiU") or []:
        result.append(json.loads(b64url_decode(item)) if isinstance(item, str) else item)
    return result


def _add_unsigned(document: dict, name: str, value) -> dict:
    document = json.loads(json.dumps(document))
    header = document.setdefault("header", {})
    header.setdefault("etsiU", []).append(b64url(json.dumps({name: value}, separators=(",", ":")).encode("utf-8")))
    return document


def timestamp_input(document: dict) -> bytes:
    """Data covered by the signature time-stamp (sigTst): the JWS Signature
    component as it appears in the document (BASE64URL, ASCII)."""
    return document["signature"].encode("ascii")


def add_signature_timestamp(document: dict, token_der: bytes) -> dict:
    return _add_unsigned(document, "sigTst", {"tstTokens": [{"val": base64.b64encode(token_der).decode("ascii")}]})


def add_validation_data(document: dict, certificates_der: list[bytes], ocsp_responses_der: list[bytes]) -> dict:
    # pkiOb objects: {"val": BASE64(DER)} (ETSI TS 119 182-1, 5.3.5)
    document = _add_unsigned(document, "xVals", [{"x509Cert": {"val": base64.b64encode(c).decode("ascii")}}
                                                 for c in certificates_der])
    return _add_unsigned(document, "rVals", {"ocspVals": [{"val": base64.b64encode(r).decode("ascii")}
                                                          for r in ocsp_responses_der]})


def level(document: dict) -> str:
    names = {next(iter(p)) for p in unsigned_properties(document)}
    if {"sigTst", "xVals", "rVals"} <= names:
        return "B-LT"
    if "sigTst" in names:
        return "B-T"
    return "B-B"
