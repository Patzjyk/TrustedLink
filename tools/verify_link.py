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
  4. the certificate was valid at the time asserted by the SIGNER (iat in the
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
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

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
    if not set(crit) <= {"iat", "sigT"} or ("iat" in header) == ("sigT" in header):
        report.fail("JAdES header needs exactly one claimed signing time (iat, or legacy sigT) and no unknown crit")
        return None, None, None
    try:
        certificate_der = base64.b64decode(header["x5c"][0], validate=True)
        certificate = x509.load_der_x509_certificate(certificate_der)
        if "iat" in header:
            if not isinstance(header["iat"], int) or isinstance(header["iat"], bool):
                raise ValueError("iat must be an integer")
            signing_time = datetime.fromtimestamp(header["iat"], tz=timezone.utc)
        else:
            signing_time = parse_utc(header["sigT"])
    except (KeyError, IndexError, TypeError, ValueError, OverflowError) as error:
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
    return payload, certificate, signing_time


# ---------- JAdES unsigned properties: B-T (time-stamp) and B-LT (validation data) ----------

def unsigned_properties(document: dict) -> list[dict]:
    items = []
    for item in (document.get("header") or {}).get("etsiU") or []:
        items.append(json.loads(b64url_decode(item)) if isinstance(item, str) else item)
    return items


TS_HASHES = {"sha256": (hashlib.sha256, hashes.SHA256), "sha384": (hashlib.sha384, hashes.SHA384),
             "sha512": (hashlib.sha512, hashes.SHA512)}


def _verify_cms_signer(signer_info, content: bytes, certificate: x509.Certificate) -> None:
    """Verify a CMS SignerInfo with signed attributes over *content* (raises on failure)."""
    hash_function, hash_class = TS_HASHES[signer_info["digest_algorithm"]["algorithm"].native]
    signed_attrs = signer_info["signed_attrs"]
    attributes = {a["type"].native: a["values"][0].native for a in signed_attrs}
    if attributes.get("message_digest") != hash_function(content).digest():
        raise ValueError("message digest attribute does not match the TSTInfo")
    data = b"\x31" + signed_attrs.dump()[1:]
    key = certificate.public_key()
    algorithm = signer_info["signature_algorithm"]
    signature = signer_info["signature"].native
    if isinstance(key, rsa.RSAPublicKey):
        if algorithm.signature_algo == "rsassa_pss":
            params = algorithm["parameters"]
            mgf_hash = TS_HASHES[params["mask_gen_algorithm"]["parameters"]["algorithm"].native][1]
            key.verify(signature, data, padding.PSS(padding.MGF1(mgf_hash()), params["salt_length"].native), hash_class())
        else:
            key.verify(signature, data, padding.PKCS1v15(), hash_class())
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(signature, data, ec.ECDSA(hash_class()))
    else:
        raise ValueError("unsupported TSA key")


def check_timestamp(document: dict, token_b64: str, report: Report):
    """Return (genTime or None, certificates in the token, TSA certificate or None)."""
    return check_rfc3161(document["signature"].encode("ascii"), token_b64, report, "the signature")


def check_rfc3161(data: bytes, token_b64: str, report: Report, what: str):
    """Verify an RFC 3161 token over *data*; returns (genTime, certificates, TSA certificate)."""
    """Verify the RFC 3161 signature time-stamp (sigTst) over the JWS signature value."""
    try:
        from asn1crypto import cms, tsp
    except ImportError:
        report.warn("time-stamp NOT checked: install asn1crypto (pip install asn1crypto)")
        return None, [], None
    try:
        signed_data = cms.ContentInfo.load(base64.b64decode(token_b64, validate=True))["content"]
        tst_der = signed_data["encap_content_info"]["content"].contents
        tst = tsp.TSTInfo.load(tst_der)
        imprint = tst["message_imprint"]
        hash_name = imprint["hash_algorithm"]["algorithm"].native
        if hash_name not in TS_HASHES or imprint["hashed_message"].native != TS_HASHES[hash_name][0](data).digest():
            report.fail(f"time-stamp does not cover {what} (message imprint mismatch)")
            return None, [], None
        certificates = [x509.load_der_x509_certificate(c.chosen.dump())
                        for c in signed_data["certificates"] or [] if c.name == "certificate"]
        signer_info = signed_data["signer_infos"][0]
        sid = signer_info["sid"]
        tsa = next(c for c in certificates if sid.name == "issuer_and_serial_number"
                   and sid.chosen["serial_number"].native == c.serial_number)
        _verify_cms_signer(signer_info, tst_der, tsa)
        gen_time = tst["gen_time"].native
    except (ValueError, KeyError, IndexError, TypeError, StopIteration, InvalidSignature) as error:
        report.fail(f"time-stamp token is not valid: {error or type(error).__name__}")
        return None, [], None
    try:
        eku = tsa.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        is_tsa = ExtendedKeyUsageOID.TIME_STAMPING in eku
    except x509.ExtensionNotFound:
        is_tsa = False
    if not is_tsa or not tsa.not_valid_before_utc <= gen_time <= tsa.not_valid_after_utc:
        report.fail("time-stamp is not signed by a time-stamping certificate valid at genTime")
        return None, certificates, None
    report.ok(f"RFC 3161 time-stamp by {_name(tsa.subject, NameOID.COMMON_NAME)}: {what} existed at "
              f"{format_utc(gen_time)} (time proven by the TSA, not by TrustedLink)")
    return gen_time, certificates, tsa


def check_validation_data(certificate: x509.Certificate, properties: list[dict], proven_time: datetime | None,
                          report: Report) -> list[x509.Certificate]:
    """B-LT: embedded certificates (xVals) and OCSP response (rVals) for the signer certificate."""
    certificates = []
    for item in properties:
        for entry in item.get("xVals", []):
            certificates.append(x509.load_der_x509_certificate(base64.b64decode(_pki_ob(entry["x509Cert"]))))
    responses = [base64.b64decode(_pki_ob(r)) for item in properties for r in (item.get("rVals") or {}).get("ocspVals", [])]
    if not responses:
        report.warn("no embedded OCSP response (level LT not reached): revocation status not proven")
        return certificates
    issuer = next((c for c in certificates if c.subject == certificate.issuer and _issued_by(certificate, c)), None)
    if issuer is None:
        report.fail("embedded validation data has no issuer certificate for the signer")
        return certificates
    from cryptography.x509 import ocsp
    for der in responses:
        try:
            response = ocsp.load_der_ocsp_response(der)
            single = next(r for r in response.responses if r.serial_number == certificate.serial_number)
        except (ValueError, StopIteration):
            continue
        responder = _ocsp_responder(response, issuer)
        if responder is None:
            report.fail("embedded OCSP response is not signed by the issuer or its authorised responder")
            return certificates
        try:
            key = responder.public_key()
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(response.signature, response.tbs_response_bytes, padding.PKCS1v15(), response.signature_hash_algorithm)
            else:
                key.verify(response.signature, response.tbs_response_bytes, ec.ECDSA(response.signature_hash_algorithm))
        except InvalidSignature:
            report.fail("embedded OCSP response signature is invalid")
            return certificates
        if single.certificate_status != ocsp.OCSPCertStatus.GOOD:
            report.fail(f"OCSP: signer certificate status is {single.certificate_status.name}")
            return certificates
        produced = response.produced_at_utc
        report.ok(f"OCSP from {_name(responder.subject, NameOID.COMMON_NAME)} ({format_utc(produced)}): "
                  "signer certificate was not revoked")
        if proven_time is not None and produced < proven_time:
            report.warn("OCSP response is older than the time-stamp; it does not cover the signing moment")
        return certificates
    report.fail("no embedded OCSP response for the signer certificate")
    return certificates


def _pki_ob(value) -> str:
    """pkiOb is {"val": BASE64}; a bare string is accepted from older producers."""
    return value["val"] if isinstance(value, dict) else value


def _ocsp_responder(response, issuer: x509.Certificate) -> x509.Certificate | None:
    def matches(candidate: x509.Certificate) -> bool:
        if response.responder_name is not None:
            return candidate.subject == response.responder_name
        key = candidate.public_key()
        raw = (key.public_bytes(Encoding.DER, PublicFormat.PKCS1) if isinstance(key, rsa.RSAPublicKey)
               else key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
        return hashlib.sha1(raw).digest() == response.responder_key_hash
    if matches(issuer):
        return issuer
    for candidate in response.certificates:
        if matches(candidate) and _issued_by(candidate, issuer):
            try:
                eku = candidate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            except x509.ExtensionNotFound:
                return None
            return candidate if ExtendedKeyUsageOID.OCSP_SIGNING in eku else None
    return None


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
                      report: Report, signer_time: datetime | None = None, proven: bool = False) -> None:
    subject = certificate.subject
    signer = " ".join(p for p in (_name(subject, NameOID.GIVEN_NAME), _name(subject, NameOID.SURNAME)) if p)
    report.info(f"signer: {signer or _name(subject, NameOID.COMMON_NAME)} ({_name(subject, NameOID.COUNTRY_NAME)})")
    issuer = _name(certificate.issuer, NameOID.COMMON_NAME) or certificate.issuer.rfc4514_string()
    report.info(f"certificate issuer: {issuer}")
    if issuer.upper().startswith("TEST "):
        report.warn("TEST certificate (e.g. Smart-ID DEMO): technically valid, not legally binding")

    # The signing time asserted by the SIGNER is iat in the signed JAdES header
    # (or created_at inside the signed data for old links). signed_at in the
    # evidence is only the service's claim and is shown for comparison.
    if payload is not None:
        signed_time = signer_time or parse_utc(payload["created_at"])
        label = ("time-stamped" if proven else "signer-asserted") + f" signing time {format_utc(signed_time)}"
        if not certificate.not_valid_before_utc <= signed_time <= certificate.not_valid_after_utc:
            report.fail(f"certificate was not valid at the {label}")
        else:
            report.ok(f"certificate was valid at the {label}")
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


def check_log(log: dict | None, document: dict, log_key_pem: bytes | None, report: Report) -> dict | None:
    """Transparency log: the link's JAdES is a leaf of a signed, time-stamped Merkle tree."""
    try:
        from tools import merkle
    except ImportError:
        import merkle
    if not log:
        report.fail("this link is NOT in the public transparency log: the service hid it or never published it")
        return None
    try:
        leaf = json.loads(log["leaf_input"])
        head = log["tree_head"]
        proof = [base64.b64decode(p) for p in log["inclusion_proof"]]
        root_hash = base64.b64decode(head["root_hash"])
    except (KeyError, TypeError, ValueError) as error:
        report.fail(f"transparency log proof is malformed: {error}")
        return None
    core = f"{document['protected']}.{document['payload']}.{document['signature']}".encode("ascii")
    if leaf.get("jades_sha256") != b64url(hashlib.sha256(core).digest()):
        report.fail("the log entry is for a different signature")
        return None
    if not merkle.verify_inclusion(merkle.leaf_hash(log["leaf_input"].encode("utf-8")), log["leaf_index"],
                                   head["tree_size"], proof, root_hash):
        report.fail("Merkle inclusion proof is NOT valid for the signed tree head")
        return None
    report.ok(f"link is entry #{log['leaf_index']} of the transparency log (tree of {head['tree_size']}, "
              f"root {head['root_hash'][:16]}...)")
    sth = canonical_json({"log": head["log"], "tree_size": head["tree_size"], "root_hash": head["root_hash"],
                          "timestamp": head["timestamp"]})
    if log_key_pem is None:
        report.warn("tree head signature NOT checked: pin the log key with --log-key (GET /api/v1/log/key, "
                    "obtained once from a source you trust)")
    else:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        try:
            load_pem_public_key(log_key_pem).verify(base64.b64decode(head["signature"]), sth)
            report.ok("signed tree head is signed by the pinned log key")
        except (InvalidSignature, ValueError):
            report.fail("signed tree head signature is NOT valid for the pinned log key")
            return head
    if head.get("tsa_token"):
        check_rfc3161(sth, head["tsa_token"], report, "this tree head")
    else:
        report.warn("tree head has no external time-stamp")
    return head


def check_issuer_qualified(certificate: x509.Certificate, at: datetime | None, trusted_lists, report: Report) -> None:
    """eIDAS: the issuer must be a qualified CA service ('CA/QC') with status granted at signing time."""
    when = at or datetime.now(timezone.utc)
    service = trusted_lists.find(certificate, {CA_QC}, when)
    if service is None:
        report.fail("certificate issuer is NOT a qualified CA service (CA/QC, granted) in the EU trusted lists "
                    f"at {format_utc(when)}")
        return
    report.ok(f"issuer '{service.name}' of {service.provider} is a qualified CA service granted in the "
              f"{service.territory} trusted list at {format_utc(when)}")


def check_tsa_qualified(tsa: x509.Certificate, gen_time: datetime, trusted_lists, report: Report) -> None:
    service = trusted_lists.find(tsa, {TSA_QTST}, gen_time, allow_self=True)
    if service is None:
        report.warn("time-stamp is NOT from a qualified time-stamping service (TSA/QTST) in the EU trusted lists")
        return
    report.ok(f"qualified electronic time stamp (eIDAS Art. 42): '{service.name}', {service.territory} trusted list")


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
        if issuer is None or (_der(issuer) == _der(current) and _der(issuer) not in anchor_der):
            report.fail(f"no trusted issuer found for {current.issuer.rfc4514_string()}")
            return
        if at is not None and not issuer.not_valid_before_utc <= at <= issuer.not_valid_after_utc:
            report.fail(f"issuer {issuer.subject.rfc4514_string()} was not valid at signing time")
            return
        if _der(issuer) in anchor_der:
            report.ok(f"certificate chains to trust anchor {issuer.subject.rfc4514_string()}")
            report.info("revocation of the CA certificates themselves is not checked (only the signer's, via OCSP)")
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
           expected_url: str | None = None, trusted_lists=None) -> dict | None:
    """Verify service evidence (format 1 or 2)."""
    fmt = evidence.get("format")
    if fmt not in EVIDENCE_FORMATS:
        report.fail(f"unknown evidence format {fmt!r}")
        return None
    if fmt == "trustedlink-evidence/2":
        return verify_jades_document(evidence.get("jades") or {}, report, expected_code, anchors, intermediates,
                                     expected_url, claimed=evidence.get("signed_at"),
                                     evidence_code=evidence.get("short_code"), trusted_lists=trusted_lists)
    try:
        payload_bytes = base64.b64decode(evidence["signed_payload_b64"], validate=True)
    except (KeyError, ValueError) as error:
        report.fail(f"signed payload cannot be decoded: {error}")
        return None
    payload = check_payload(payload_bytes, expected_code, None, report, evidence.get("short_code"))
    certificate = check_signature(evidence, report)
    return _finish(payload, certificate, None, evidence.get("signed_at"), anchors, intermediates, report,
                   trusted_lists=trusted_lists)


def verify_jades_document(document: dict, report: Report, expected_code: str | None = None,
                          anchors: list[x509.Certificate] | None = None,
                          intermediates: list[x509.Certificate] | None = None,
                          expected_url: str | None = None, claimed: str | None = None,
                          evidence_code: str | None = None, trusted_lists=None) -> dict | None:
    """Verify a self-contained JAdES file; needs nothing from the service."""
    payload_bytes, certificate, signer_time = check_jades(document, report)
    payload = check_payload(payload_bytes, expected_code, expected_url, report, evidence_code) if payload_bytes else None
    proven_time, extra = None, []
    if payload_bytes is not None:
        properties = unsigned_properties(document)
        tokens = [p["sigTst"]["tstTokens"][0]["val"] for p in properties if "sigTst" in p]
        if not tokens:
            report.warn("JAdES level B-B: no time-stamp, the signing time is only asserted by the signer")
        else:
            proven_time, tsa_certificates, tsa = check_timestamp(document, tokens[0], report)
            extra += tsa_certificates
            if tsa is not None and trusted_lists is not None:
                check_tsa_qualified(tsa, proven_time, trusted_lists, report)
            if proven_time is not None and signer_time is not None:
                delta = (proven_time - signer_time).total_seconds()
                if not -120 <= delta <= 86400:
                    report.warn(f"time-stamp is {delta:.0f}s away from the signer-asserted signing time (iat)")
            extra += check_validation_data(certificate, properties, proven_time, report)
    return _finish(payload, certificate, proven_time or signer_time, claimed, anchors,
                   list(intermediates or []) + extra, report, proven=proven_time is not None,
                   trusted_lists=trusted_lists)


def _finish(payload, certificate, signer_time, claimed, anchors, intermediates, report, proven=False,
            trusted_lists=None) -> dict | None:
    if certificate is not None:
        check_certificate(certificate, payload, claimed, report, signer_time, proven)
        at = signer_time or (parse_utc(payload["created_at"]) if payload else None)
        if trusted_lists is not None:
            check_issuer_qualified(certificate, at, trusted_lists, report)
        else:
            check_chain(certificate, anchors or [], intermediates or [], at, report)
    if payload is not None:
        report.info(f"signed destination: {payload['original_url']}")
        if payload["expires_at"] and parse_utc(payload["expires_at"]) <= datetime.now(timezone.utc):
            report.warn(f"link expired at {payload['expires_at']} (signed expiry)")
    return payload


EU_LOTL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
TEST_LOTL = "https://open-eid.github.io/test-TL/tl-mp-test-EE.xml"
TEST_LOTL_SIGNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trust", "open-eid-test-lotl-signer.crt")
CA_QC = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC"
TSA_QTST = "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST"


def load_trusted_lists(args, report: Report):
    location, signer = None, args.lotl_signer
    if args.test_lotl:
        location, signer = TEST_LOTL, signer or TEST_LOTL_SIGNER
        report.warn("using the Estonian TEST trusted list: only for DEMO signatures, not legally valid")
    elif args.eu_lotl:
        location = EU_LOTL
    elif args.lotl:
        location = args.lotl
    if location is None:
        return None
    if not signer:
        raise ValueError("--lotl-signer is required: the LOTL signature must be checked against a pinned certificate")
    try:
        from tools import trusted_lists as tl
    except ImportError:
        import trusted_lists as tl  # when run as a plain script from tools/
    lists = tl.load_lotl(location, tl.load_certificates(signer), set(args.territory or []) or None)
    for source in lists.sources:
        report.info(f"trusted list: {source}")
    return lists


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a TrustedLink short link without trusting the service.")
    parser.add_argument("short_url", nargs="?", help="e.g. https://link.example/AbC12345")
    parser.add_argument("--evidence", help="verify a saved evidence JSON file instead of downloading it")
    parser.add_argument("--jades", help="verify a saved JAdES signature file (works without the service)")
    parser.add_argument("--trust-anchors", help="PEM file with CA root certificates you trust")
    parser.add_argument("--intermediates", help="PEM file with intermediate CA certificates")
    parser.add_argument("--no-redirect-check", action="store_true", help="do not query the live redirect")
    parser.add_argument("--log-key", help="pinned PEM public key of the transparency log")
    parser.add_argument("--save-sth", help="write the signed tree head to this file (for tools/log_monitor.py)")
    tl = parser.add_argument_group("EU trusted lists (instead of --trust-anchors)")
    tl.add_argument("--eu-lotl", action="store_true",
                    help=f"use the EU List of Trusted Lists ({EU_LOTL}); needs --lotl-signer")
    tl.add_argument("--lotl", help="location (URL or file) of a list of trusted lists")
    tl.add_argument("--lotl-signer", help="PEM/DER file with the pinned LOTL signing certificate(s), "
                                          "as published in the Official Journal of the EU")
    tl.add_argument("--territory", action="append", help="load only these national lists, e.g. EE (repeatable)")
    tl.add_argument("--test-lotl", action="store_true",
                    help="use the Estonian TEST list (open-eid) for Smart-ID DEMO signatures; NOT legally valid")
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
        trusted_lists = load_trusted_lists(args, report)
        intermediates = load_pem_bundle(args.intermediates) if args.intermediates else []
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    expected_url = args.short_url.rstrip("/") if args.short_url else None
    if jades_document is not None:
        payload = verify_jades_document(jades_document, report, code, anchors, intermediates, expected_url,
                                        trusted_lists=trusted_lists)
    else:
        payload = verify(evidence, report, code, anchors, intermediates, expected_url, trusted_lists=trusted_lists)
    if evidence is not None and evidence.get("jades"):
        log_key = open(args.log_key, "rb").read() if args.log_key else None
        head = check_log(evidence.get("log"), evidence["jades"], log_key, report)
        if head and args.save_sth:
            with open(args.save_sth, "w", encoding="utf-8") as handle:
                json.dump(head, handle)
    if payload is not None and base_url and not args.no_redirect_check:
        try:
            check_redirect(base_url, payload["short_code"], payload, report)
        except OSError as error:
            report.warn(f"redirect check skipped: {error}")

    print("RESULT:", "NOT VERIFIED" if report.failed else "VERIFIED: the evidence is authentic (read WARN lines for what was not checked)")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
