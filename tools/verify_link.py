#!/usr/bin/env python3
"""Independent verifier for TrustedLink short links.

This script deliberately does NOT import any TrustedLink code and does not
use its database. It needs only the Python standard library and the
`cryptography` package. The TrustedLink service is treated as an untrusted
courier: everything is recomputed from the evidence bytes.

Usage:
    python tools/verify_link.py https://link.example/AbC12345
    python tools/verify_link.py --jades trustedlink-AbC12345.jades.json   # no service needed
    python tools/verify_link.py --evidence evidence.json
    python tools/verify_link.py URL --trust-anchors roots.pem [--intermediates ca.pem]

Checks:
  1. the signed link data (canonical JSON) is well formed;
  2. it belongs to the requested short code and, for JAdES links, to the
     exact short URL (domain) you asked about;
  3. the signature is valid: a JAdES signature (ETSI TS 119 182-1, PS512,
     signing certificate protected by x5t#S256) for new links, a raw
     RSASSA-PSS value for links signed before JAdES;
  4. the certificate was valid at the time asserted by the SIGNER (sigT in the
     signed JAdES header / created_at in the signed data, not a time claimed
     by the service), allows non-repudiation and carries QcCompliance;
  5. optionally: the certificate chains to a trust anchor YOU supply;
  6. online mode: the service really redirects to the signed destination.

Exit code: 0 if no check FAILED, 1 otherwise, 2 for usage/network errors.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtensionOID, NameOID

EVIDENCE_FORMATS = {"trustedlink-evidence/1", "trustedlink-evidence/2"}
PAYLOAD_KEYS = {
    1: {"service", "version", "short_code", "original_url", "created_at", "expires_at"},
    2: {"service", "version", "short_code", "short_url", "original_url", "created_at", "expires_at"},
}
HASHES = {
    "SHA-256": hashes.SHA256, "SHA-384": hashes.SHA384, "SHA-512": hashes.SHA512,
    "SHA3-256": hashes.SHA3_256, "SHA3-384": hashes.SHA3_384, "SHA3-512": hashes.SHA3_512,
}
MIN_RSA_BITS = 2048
QC_STATEMENTS_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3")
QC_COMPLIANCE_DER = bytes.fromhex("060604008e460101")  # 0.4.0.1862.1.1
QC_SSCD_DER = bytes.fromhex("060604008e460104")  # 0.4.0.1862.1.4


class Report:
    def __init__(self, out=sys.stdout):
        self.out = out
        self.failed = False

    def _line(self, mark: str, text: str) -> None:
        print(f"[{mark}] {text}", file=self.out)

    def ok(self, text: str) -> None:
        self._line(" OK ", text)

    def warn(self, text: str) -> None:
        self._line("WARN", text)

    def info(self, text: str) -> None:
        self._line("INFO", text)

    def fail(self, text: str) -> None:
        self.failed = True
        self._line("FAIL", text)


# ---------- helpers ----------

def canonical_json(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_utc(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_short_url(short_url: str) -> tuple[str, str]:
    """Return (service base URL, short code) for https://host[/prefix]/CODE."""
    parts = urlsplit(short_url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("short URL must be an absolute http(s) URL")
    path = parts.path.rstrip("/")
    prefix, _, code = path.rpartition("/")
    if not code:
        raise ValueError("short URL has no short code")
    return urlunsplit((parts.scheme, parts.netloc, prefix, "", "")), code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_get(url: str, follow_redirects: bool = True, timeout: float = 15) -> tuple[int, dict, bytes]:
    handlers = [] if follow_redirects else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={"User-Agent": "trustedlink-verify/1", "Accept": "application/json"})
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


# ---------- checks ----------

def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text:
        raise ValueError("invalid base64url value")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def check_payload(payload_bytes: bytes, expected_code: str | None, expected_url: str | None,
                  report: Report, evidence_code: str | None = None) -> dict | None:
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except ValueError as error:
        report.fail(f"signed link data cannot be decoded: {error}")
        return None
    version = payload.get("version") if isinstance(payload, dict) else None
    if version not in PAYLOAD_KEYS or set(payload) != PAYLOAD_KEYS[version] or payload["service"] != "TrustedLink":
        report.fail("signed data is not TrustedLink link data")
        return None
    if canonical_json(payload) != payload_bytes:
        report.fail("signed link data is not canonical JSON (ambiguous bytes)")
        return None
    report.ok(f"signed data is canonical TrustedLink v{version} link data")

    code = payload["short_code"]
    if evidence_code is not None and evidence_code != code:
        report.fail(f"evidence is for {evidence_code!r} but the signed data is for {code!r}")
    elif expected_code is not None and expected_code != code:
        report.fail(f"you asked about {expected_code!r} but the signed data is for {code!r}")
    else:
        report.ok(f"signed data belongs to short code {code}")
    if version >= 2:
        if not payload["short_url"].endswith("/" + code):
            report.fail("signed short URL does not end with the signed short code")
        elif expected_url is not None and expected_url.rstrip("/") != payload["short_url"]:
            report.fail(f"the creator signed {payload['short_url']!r}, not {expected_url!r} (other domain?)")
        else:
            report.ok(f"signed for the short URL {payload['short_url']}")
    return payload


def check_jades(document: dict, report: Report) -> tuple[bytes | None, x509.Certificate | None, datetime | None]:
    """Verify a JAdES-B-B (or higher) signature. Returns (payload, certificate, signer-asserted time)."""
    try:
        protected_b64 = document["protected"]
        header = json.loads(b64url_decode(protected_b64))
        payload = b64url_decode(document["payload"])
        value = b64url_decode(document["signature"])
    except (KeyError, TypeError, ValueError) as error:
        report.fail(f"JAdES signature cannot be decoded: {error}")
        return None, None, None
    if header.get("alg") != "PS512":
        report.fail(f"unsupported JAdES algorithm {header.get('alg')!r}")
        return None, None, None
    crit = header.get("crit") or []
    if "sigT" not in crit or not set(crit) <= {"sigT"}:
        report.fail("JAdES header must mark exactly the understood parameters as critical (sigT)")
        return None, None, None
    try:
        certificate_der = base64.b64decode(header["x5c"][0], validate=True)
        certificate = x509.load_der_x509_certificate(certificate_der)
        signing_time = parse_utc(header["sigT"])
    except (KeyError, IndexError, TypeError, ValueError) as error:
        report.fail(f"JAdES header is incomplete: {error}")
        return None, None, None
    if header.get("x5t#S256") != b64url(hashlib.sha256(certificate_der).digest()):
        report.fail("signed certificate reference (x5t#S256) does not match the certificate")
        return None, certificate, None
    report.ok("JAdES header protects the signing certificate reference (x5t#S256)")
    key = certificate.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
        report.fail("certificate key is not RSA >= 2048 bits")
        return None, certificate, None
    try:
        key.verify(value, f"{protected_b64}.{document['payload']}".encode("ascii"),
                   padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64), hashes.SHA512())
    except InvalidSignature:
        report.fail("JAdES signature does NOT match the signed data and certificate")
        return None, certificate, None
    report.ok("JAdES (PS512) signature is valid")
    unsigned = (document.get("header") or {}).get("etsiU")
    if not unsigned:
        report.warn("JAdES level B-B: no qualified timestamp, the signing time is only asserted by the signer")
    return payload, certificate, signing_time


def check_signature(evidence: dict, report: Report) -> x509.Certificate | None:
    try:
        payload_bytes = base64.b64decode(evidence["signed_payload_b64"], validate=True)
        value = base64.b64decode(evidence["signature"]["value_b64"], validate=True)
        certificate = x509.load_der_x509_certificate(base64.b64decode(evidence["certificate"]["der_b64"], validate=True))
        algorithm = evidence["signature"]["algorithm"]
        params = evidence["signature"]["parameters"] or {}
    except (KeyError, TypeError, ValueError) as error:
        report.fail(f"signature or certificate cannot be decoded: {error}")
        return None

    hash_name = params.get("hashAlgorithm")
    if algorithm != "rsassa-pss" or hash_name not in HASHES:
        report.fail(f"unsupported signature algorithm {algorithm!r} / {hash_name!r}")
        return certificate
    digest = HASHES[hash_name]()
    mgf = params.get("maskGenAlgorithm") or {"algorithm": "id-mgf1", "parameters": {"hashAlgorithm": hash_name}}
    if (
        mgf.get("algorithm") != "id-mgf1"
        or (mgf.get("parameters") or {}).get("hashAlgorithm") != hash_name
        or params.get("saltLength", digest.digest_size) != digest.digest_size
        or params.get("trailerField", "0xbc") != "0xbc"
    ):
        report.fail("unsupported RSASSA-PSS parameters")
        return certificate

    key = certificate.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
        report.fail("certificate key is not RSA >= 2048 bits")
        return certificate
    try:
        key.verify(value, payload_bytes, padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size), digest)
    except InvalidSignature:
        report.fail("signature does NOT match the signed payload and certificate")
        return certificate
    report.ok(f"RSASSA-PSS/{hash_name} signature is valid for the signed payload")
    return certificate


def _name(name: x509.Name, oid) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def check_certificate(certificate: x509.Certificate, payload: dict | None, claimed: str | None,
                      report: Report, signer_time: datetime | None = None) -> None:
    subject = certificate.subject
    signer = " ".join(p for p in (_name(subject, NameOID.GIVEN_NAME), _name(subject, NameOID.SURNAME)) if p)
    report.info(f"signer: {signer or _name(subject, NameOID.COMMON_NAME)} ({_name(subject, NameOID.COUNTRY_NAME)})")
    issuer = _name(certificate.issuer, NameOID.COMMON_NAME) or certificate.issuer.rfc4514_string()
    report.info(f"certificate issuer: {issuer}")
    if issuer.upper().startswith("TEST "):
        report.warn("TEST certificate (e.g. Smart-ID DEMO): technically valid, not legally binding")

    # The signing time asserted by the SIGNER is sigT in the signed JAdES header
    # (or created_at inside the signed data for old links). signed_at in the
    # evidence is only the service's claim and is shown for comparison.
    if payload is not None:
        signed_time = signer_time or parse_utc(payload["created_at"])
        label = format_utc(signed_time)
        if not certificate.not_valid_before_utc <= signed_time <= certificate.not_valid_after_utc:
            report.fail(f"certificate was not valid at the signer-asserted signing time {label}")
        else:
            report.ok(f"certificate was valid at the signer-asserted signing time {label}")
        if claimed:
            delta = (datetime.fromisoformat(claimed.replace("Z", "+00:00")) - signed_time).total_seconds()
            if not -60 <= delta <= 600:
                report.warn(f"service-reported signing time {claimed} differs from signed created_at by {delta:.0f}s")

    try:
        key_usage = certificate.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if key_usage.content_commitment:
            report.ok("certificate allows non-repudiation (electronic signatures)")
        else:
            report.fail("certificate is not a signing (non-repudiation) certificate")
    except x509.ExtensionNotFound:
        report.fail("certificate has no key usage extension")

    try:
        qc = certificate.extensions.get_extension_for_oid(QC_STATEMENTS_OID).value
        qc_bytes = qc.value if isinstance(qc, x509.UnrecognizedExtension) else b""
    except x509.ExtensionNotFound:
        qc_bytes = b""
    if QC_COMPLIANCE_DER in qc_bytes:
        report.ok("certificate declares itself qualified (QcCompliance)"
                  + (" on a QSCD" if QC_SSCD_DER in qc_bytes else ""))
    else:
        report.fail("certificate is not a qualified certificate (no QcCompliance statement)")


def load_pem_bundle(path: str) -> list[x509.Certificate]:
    with open(path, "rb") as handle:
        return x509.load_pem_x509_certificates(handle.read())


def check_chain(certificate: x509.Certificate, anchors: list[x509.Certificate],
                intermediates: list[x509.Certificate], at: datetime | None, report: Report) -> None:
    """Follow issuer links up to one of YOUR trust anchors, verifying each signature."""
    if not anchors:
        report.warn("certificate chain NOT checked: pass --trust-anchors with the CA roots you trust "
                    "(a self-made 'qualified' certificate passes the checks above)")
        return
    anchor_der = {_der(a) for a in anchors}
    current, pool = certificate, list(intermediates) + list(anchors)
    for _ in range(8):
        issuer = next((c for c in pool if c.subject == current.issuer and _issued_by(current, c)), None)
        if issuer is None:
            report.fail(f"no trusted issuer found for {current.issuer.rfc4514_string()}")
            return
        if at is not None and not issuer.not_valid_before_utc <= at <= issuer.not_valid_after_utc:
            report.fail(f"issuer {issuer.subject.rfc4514_string()} was not valid at signing time")
            return
        if _der(issuer) in anchor_der:
            report.ok(f"certificate chains to trust anchor {issuer.subject.rfc4514_string()}")
            report.warn("revocation status (OCSP/CRL) is not checked by this verifier")
            return
        current = issuer
    report.fail("certificate chain is too long")


def _der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(Encoding.DER)


def _issued_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def check_redirect(base_url: str, code: str, payload: dict, report: Report) -> None:
    """Ask the live service where it sends visitors and compare with the SIGNED destination."""
    status, headers, _ = http_get(f"{base_url}/{code}/go", follow_redirects=False)
    location = headers.get("Location") or headers.get("location")
    if status in (301, 302, 303, 307, 308):
        if location == payload["original_url"]:
            report.ok(f"service redirects exactly to the signed destination {location}")
        else:
            report.fail(f"service redirects to {location!r}, but the creator signed {payload['original_url']!r}")
    else:
        report.warn(f"service did not redirect (HTTP {status}); link may be expired, disabled or untrusted")


def verify(evidence: dict, report: Report, expected_code: str | None = None,
           anchors: list[x509.Certificate] | None = None,
           intermediates: list[x509.Certificate] | None = None,
           expected_url: str | None = None) -> dict | None:
    """Verify service evidence (format 1 or 2)."""
    fmt = evidence.get("format")
    if fmt not in EVIDENCE_FORMATS:
        report.fail(f"unknown evidence format {fmt!r}")
        return None
    if fmt == "trustedlink-evidence/2":
        return verify_jades_document(evidence.get("jades") or {}, report, expected_code, anchors, intermediates,
                                     expected_url, claimed=evidence.get("signed_at"),
                                     evidence_code=evidence.get("short_code"))
    try:
        payload_bytes = base64.b64decode(evidence["signed_payload_b64"], validate=True)
    except (KeyError, ValueError) as error:
        report.fail(f"signed payload cannot be decoded: {error}")
        return None
    payload = check_payload(payload_bytes, expected_code, None, report, evidence.get("short_code"))
    certificate = check_signature(evidence, report)
    return _finish(payload, certificate, None, evidence.get("signed_at"), anchors, intermediates, report)


def verify_jades_document(document: dict, report: Report, expected_code: str | None = None,
                          anchors: list[x509.Certificate] | None = None,
                          intermediates: list[x509.Certificate] | None = None,
                          expected_url: str | None = None, claimed: str | None = None,
                          evidence_code: str | None = None) -> dict | None:
    """Verify a self-contained JAdES file; needs nothing from the service."""
    payload_bytes, certificate, signer_time = check_jades(document, report)
    payload = check_payload(payload_bytes, expected_code, expected_url, report, evidence_code) if payload_bytes else None
    return _finish(payload, certificate, signer_time, claimed, anchors, intermediates, report)


def _finish(payload, certificate, signer_time, claimed, anchors, intermediates, report) -> dict | None:
    if certificate is not None:
        check_certificate(certificate, payload, claimed, report, signer_time)
        at = signer_time or (parse_utc(payload["created_at"]) if payload else None)
        check_chain(certificate, anchors or [], intermediates or [], at, report)
    if payload is not None:
        report.info(f"signed destination: {payload['original_url']}")
        if payload["expires_at"] and parse_utc(payload["expires_at"]) <= datetime.now(timezone.utc):
            report.warn(f"link expired at {payload['expires_at']} (signed expiry)")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a TrustedLink short link without trusting the service.")
    parser.add_argument("short_url", nargs="?", help="e.g. https://link.example/AbC12345")
    parser.add_argument("--evidence", help="verify a saved evidence JSON file instead of downloading it")
    parser.add_argument("--jades", help="verify a saved JAdES signature file (works without the service)")
    parser.add_argument("--trust-anchors", help="PEM file with CA root certificates you trust")
    parser.add_argument("--intermediates", help="PEM file with intermediate CA certificates")
    parser.add_argument("--no-redirect-check", action="store_true", help="do not query the live redirect")
    args = parser.parse_args(argv)
    if not args.short_url and not args.evidence and not args.jades:
        parser.error("give a short URL, --jades FILE or --evidence FILE")

    report = Report()
    base_url = code = None
    try:
        if args.short_url:
            base_url, code = split_short_url(args.short_url)
        jades_document = None
        if args.jades:
            with open(args.jades, encoding="utf-8") as handle:
                jades_document = json.load(handle)
            evidence = None
        elif args.evidence:
            with open(args.evidence, encoding="utf-8") as handle:
                evidence = json.load(handle)
        else:
            status, _, body = http_get(f"{base_url}/api/v1/links/{code}/evidence")
            if status != 200:
                print(f"evidence not available: HTTP {status} {body[:200]!r}", file=sys.stderr)
                return 2
            evidence = json.loads(body)
        anchors = load_pem_bundle(args.trust_anchors) if args.trust_anchors else []
        intermediates = load_pem_bundle(args.intermediates) if args.intermediates else []
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    expected_url = args.short_url.rstrip("/") if args.short_url else None
    if jades_document is not None:
        payload = verify_jades_document(jades_document, report, code, anchors, intermediates, expected_url)
    else:
        payload = verify(evidence, report, code, anchors, intermediates, expected_url)
    if payload is not None and base_url and not args.no_redirect_check:
        try:
            check_redirect(base_url, payload["short_code"], payload, report)
        except OSError as error:
            report.warn(f"redirect check skipped: {error}")

    print("RESULT:", "NOT VERIFIED" if report.failed else "VERIFIED: the evidence is authentic (read WARN lines for what was not checked)")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
