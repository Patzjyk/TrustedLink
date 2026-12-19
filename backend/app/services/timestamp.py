"""RFC 3161 time-stamps from an external (qualified) time-stamping authority.

A time-stamp token proves that the signature existed at the TSA's time
(genTime). The time is asserted by an independent trust service provider, not
by TrustedLink, so neither the service nor the signer can back- or post-date
a link. Under eIDAS (Art. 41-42) a qualified electronic time stamp from a TSA
listed in an EU Trusted List enjoys the presumption of accuracy.
"""
import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime

from asn1crypto import cms, core, tsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_HASHES = {"sha256": (hashlib.sha256, hashes.SHA256), "sha384": (hashlib.sha384, hashes.SHA384),
           "sha512": (hashlib.sha512, hashes.SHA512)}


class TimestampError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class TimestampInfo:
    gen_time: datetime
    tsa_certificate_der: bytes
    tsa_name: str | None
    certificates_der: tuple[bytes, ...]  # all certificates carried in the token


def build_request(data: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    nonce = nonce if nonce is not None else secrets.randbits(63)
    request = tsp.TimeStampReq({
        "version": 1,
        "message_imprint": {"hash_algorithm": {"algorithm": "sha256"}, "hashed_message": hashlib.sha256(data).digest()},
        "nonce": nonce,
        "cert_req": True,
    })
    return request.dump(), nonce


def parse_response(response_der: bytes, data: bytes, nonce: int) -> bytes:
    """Return the DER time-stamp token from a TSA response after verifying it."""
    try:
        # read the status first: a rejection carries no token (asn1crypto would refuse to parse it)
        status = tsp.PKIStatusInfo.load(core.Sequence.load(response_der)[0].dump())["status"].native
    except (ValueError, IndexError, TypeError):
        raise TimestampError("invalid_tsa_response")
    if status not in ("granted", "granted_with_mods"):
        raise TimestampError("timestamp_rejected")
    try:
        response = tsp.TimeStampResp.load(response_der)
        token = response["time_stamp_token"].dump()
        info_nonce = response["time_stamp_token"]["content"]["encap_content_info"]["content"].parsed["nonce"].native
    except (ValueError, KeyError, TypeError):
        raise TimestampError("invalid_tsa_response")
    if info_nonce != nonce:
        raise TimestampError("timestamp_nonce_mismatch")
    verify_token(token, data)
    return token


def verify_token(token_der: bytes, data: bytes) -> TimestampInfo:
    """Verify a time-stamp token over *data* (imprint, CMS signature, TSA certificate)."""
    try:
        content_info = cms.ContentInfo.load(token_der)
        signed_data = content_info["content"]
        encap = signed_data["encap_content_info"]
        if encap["content_type"].native != "tst_info":
            raise TimestampError("invalid_timestamp")
        tst_der = encap["content"].contents
        tst = tsp.TSTInfo.load(tst_der)
        imprint = tst["message_imprint"]
        hash_name = imprint["hash_algorithm"]["algorithm"].native
        signer_info = signed_data["signer_infos"][0]
    except (ValueError, KeyError, IndexError, TypeError):
        raise TimestampError("invalid_timestamp")

    if hash_name not in _HASHES or imprint["hashed_message"].native != _HASHES[hash_name][0](data).digest():
        raise TimestampError("timestamp_imprint_mismatch")

    certificates = [c.chosen.dump() for c in signed_data["certificates"] or [] if c.name == "certificate"]
    tsa_certificate = _find_signer_certificate(signer_info, certificates)
    _verify_signer_info(signer_info, tst_der, tsa_certificate)

    gen_time = tst["gen_time"].native
    if not tsa_certificate.not_valid_before_utc <= gen_time <= tsa_certificate.not_valid_after_utc:
        raise TimestampError("tsa_certificate_not_valid")
    try:
        eku = tsa_certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        raise TimestampError("not_a_tsa_certificate")
    if ExtendedKeyUsageOID.TIME_STAMPING not in eku:
        raise TimestampError("not_a_tsa_certificate")

    names = tsa_certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return TimestampInfo(gen_time, tsa_certificate.public_bytes(Encoding.DER), str(names[0].value) if names else None,
                         tuple(certificates))


def _find_signer_certificate(signer_info, certificates: list[bytes]) -> x509.Certificate:
    sid = signer_info["sid"]
    for der in certificates:
        certificate = x509.load_der_x509_certificate(der)
        if sid.name == "issuer_and_serial_number":
            if sid.chosen["serial_number"].native == certificate.serial_number:
                return certificate
        else:
            try:
                ski = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
            except x509.ExtensionNotFound:
                continue
            if ski == sid.chosen.native:
                return certificate
    raise TimestampError("tsa_certificate_missing")


def _verify_signer_info(signer_info, content: bytes, certificate: x509.Certificate) -> None:
    digest_name = signer_info["digest_algorithm"]["algorithm"].native
    if digest_name not in _HASHES:
        raise TimestampError("unsupported_algorithm")
    hash_function, hash_class = _HASHES[digest_name]
    signed_attrs = signer_info["signed_attrs"]
    attributes = {a["type"].native: a["values"][0].native for a in signed_attrs}
    if attributes.get("content_type") != "tst_info" or attributes.get("message_digest") != hash_function(content).digest():
        raise TimestampError("invalid_timestamp")
    to_verify = b"\x31" + signed_attrs.dump()[1:]  # [0] IMPLICIT -> SET OF for the signature
    signature = signer_info["signature"].native
    algorithm = signer_info["signature_algorithm"]
    key = certificate.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            if algorithm.signature_algo == "rsassa_pss":
                params = algorithm["parameters"]
                salt = params["salt_length"].native
                mgf_hash = _HASHES[params["mask_gen_algorithm"]["parameters"]["algorithm"].native][1]
                key.verify(signature, to_verify, padding.PSS(padding.MGF1(mgf_hash()), salt), hash_class())
            else:
                key.verify(signature, to_verify, padding.PKCS1v15(), hash_class())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, to_verify, ec.ECDSA(hash_class()))
        else:
            raise TimestampError("unsupported_algorithm")
    except InvalidSignature:
        raise TimestampError("timestamp_signature_invalid")
    except KeyError:
        raise TimestampError("unsupported_algorithm")

