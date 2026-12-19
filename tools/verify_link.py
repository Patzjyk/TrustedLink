#!/usr/bin/env python3
"""Independent verifier for TrustedLink short links.

This script deliberately does NOT import any TrustedLink code and does not
use its database. It needs only the Python standard library and the
`cryptography` package. The TrustedLink service is treated as an untrusted
courier: everything is recomputed from the evidence bytes.

Usage:
    python tools/verify_link.py https://link.example/AbC12345
    python tools/verify_link.py --evidence evidence.json
    python tools/verify_link.py URL --trust-anchors roots.pem [--intermediates ca.pem]

Checks:
  1. the evidence format and the signed payload (canonical JSON) are well formed;
  2. the signed payload belongs to the requested short code;
  3. the RSASSA-PSS signature over the payload is valid for the certificate;
  4. the certificate was valid when the creator signed (created_at inside the
     signed payload, i.e. a time asserted by the signer, not by the service),
     allows non-repudiation and carries the QcCompliance statement;
  5. optionally: the certificate chains to a trust anchor YOU supply;
  6. online mode: the service really redirects to the signed destination.

Exit code: 0 if no check FAILED, 1 otherwise, 2 for usage/network errors.
"""
from __future__ import annotations

import argparse
import base64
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

EVIDENCE_FORMAT = "trustedlink-evidence/1"
PAYLOAD_KEYS = {"service", "version", "short_code", "original_url", "created_at", "expires_at"}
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

def check_payload(evidence: dict, expected_code: str | None, report: Report) -> dict | None:
    if evidence.get("format") != EVIDENCE_FORMAT:
        report.fail(f"unknown evidence format {evidence.get('format')!r}")
        return None
    try:
        payload_bytes = base64.b64decode(evidence["signed_payload_b64"], validate=True)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (KeyError, ValueError) as error:
        report.fail(f"signed payload cannot be decoded: {error}")
        return None
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_KEYS:
        report.fail("signed payload does not have the expected fields")
        return None
    if payload["service"] != "TrustedLink" or payload["version"] != 1:
        report.fail("signed payload is not a TrustedLink v1 link")
        return None
    if canonical_json(payload) != payload_bytes:
        report.fail("signed payload is not canonical JSON (ambiguous bytes)")
        return None
    report.ok("signed payload is canonical TrustedLink v1 JSON")

    code = payload["short_code"]
    if evidence.get("short_code") != code:
        report.fail(f"evidence is for {evidence.get('short_code')!r} but the signed payload is for {code!r}")
    elif expected_code is not None and expected_code != code:
        report.fail(f"you asked about {expected_code!r} but the signed payload is for {code!r}")
    else:
        report.ok(f"signed payload belongs to short code {code}")
    return payload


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


def check_certificate(certificate: x509.Certificate, payload: dict | None, evidence: dict, report: Report) -> None:
    subject = certificate.subject
    signer = " ".join(p for p in (_name(subject, NameOID.GIVEN_NAME), _name(subject, NameOID.SURNAME)) if p)
    report.info(f"signer: {signer or _name(subject, NameOID.COMMON_NAME)} ({_name(subject, NameOID.COUNTRY_NAME)})")
    issuer = _name(certificate.issuer, NameOID.COMMON_NAME) or certificate.issuer.rfc4514_string()
    report.info(f"certificate issuer: {issuer}")
    if issuer.upper().startswith("TEST "):
        report.warn("TEST certificate (e.g. Smart-ID DEMO): technically valid, not legally binding")

    # The signing time asserted by the SIGNER is created_at inside the signed payload.
    # signed_at in the evidence is only the service's claim and is shown for comparison.
    if payload is not None:
        signed_time = parse_utc(payload["created_at"])
        if not certificate.not_valid_before_utc <= signed_time <= certificate.not_valid_after_utc:
            report.fail(f"certificate was not valid at the signed creation time {payload['created_at']}")
        else:
            report.ok(f"certificate was valid at the signed creation time {payload['created_at']}")
        claimed = evidence.get("signed_at")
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
           intermediates: list[x509.Certificate] | None = None) -> dict | None:
    payload = check_payload(evidence, expected_code, report)
    certificate = check_signature(evidence, report)
    if certificate is not None:
        check_certificate(certificate, payload, evidence, report)
        at = parse_utc(payload["created_at"]) if payload else None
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
    parser.add_argument("--trust-anchors", help="PEM file with CA root certificates you trust")
    parser.add_argument("--intermediates", help="PEM file with intermediate CA certificates")
    parser.add_argument("--no-redirect-check", action="store_true", help="do not query the live redirect")
    args = parser.parse_args(argv)
    if not args.short_url and not args.evidence:
        parser.error("give a short URL or --evidence FILE")

    report = Report()
    base_url = code = None
    try:
        if args.short_url:
            base_url, code = split_short_url(args.short_url)
        if args.evidence:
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

    payload = verify(evidence, report, code, anchors, intermediates)
    if payload is not None and base_url and not args.no_redirect_check:
        try:
            check_redirect(base_url, payload["short_code"], payload, report)
        except OSError as error:
            report.warn(f"redirect check skipped: {error}")

    print("RESULT:", "NOT VERIFIED" if report.failed else "VERIFIED: the evidence is authentic (read WARN lines for what was not checked)")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
