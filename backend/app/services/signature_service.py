"""Provider-independent verification of electronic signatures.

verify_signature() checks that a signature value was produced over exactly the
given data with the private key belonging to the given certificate. Only
algorithms used by the supported providers are accepted (allow-list).
"""
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from backend.app.integrations.electronic_signature.provider import SignatureData

_HASHES = {
    "SHA-256": hashes.SHA256,
    "SHA-384": hashes.SHA384,
    "SHA-512": hashes.SHA512,
    "SHA3-256": hashes.SHA3_256,
    "SHA3-384": hashes.SHA3_384,
    "SHA3-512": hashes.SHA3_512,
}
MIN_RSA_KEY_SIZE = 2048


@dataclass(frozen=True)
class SignatureVerification:
    valid: bool
    reason: str | None = None  # machine-readable reason when invalid


def verify_signature(data: bytes, signature: SignatureData) -> SignatureVerification:
    """Verify an RSASSA-PSS signature over *data*."""
    if signature.signature_algorithm != "rsassa-pss":
        return SignatureVerification(False, "unsupported_algorithm")

    params = signature.algorithm_parameters or {}
    hash_name = params.get("hashAlgorithm")
    if hash_name not in _HASHES:
        return SignatureVerification(False, "unsupported_algorithm")
    hash_algorithm = _HASHES[hash_name]()

    # RFC 8017 parameters: MGF1 with the same hash, salt length = hash length, trailer 0xbc
    mgf = params.get("maskGenAlgorithm") or {"algorithm": "id-mgf1", "parameters": {"hashAlgorithm": hash_name}}
    if mgf.get("algorithm") != "id-mgf1" or (mgf.get("parameters") or {}).get("hashAlgorithm") != hash_name:
        return SignatureVerification(False, "unsupported_algorithm")
    if params.get("saltLength", hash_algorithm.digest_size) != hash_algorithm.digest_size:
        return SignatureVerification(False, "unsupported_algorithm")
    if params.get("trailerField", "0xbc") != "0xbc":
        return SignatureVerification(False, "unsupported_algorithm")

    try:
        certificate = x509.load_der_x509_certificate(signature.certificate_der)
    except ValueError:
        return SignatureVerification(False, "invalid_certificate")
    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < MIN_RSA_KEY_SIZE:
        return SignatureVerification(False, "unsupported_key")

    try:
        public_key.verify(
            signature.signature_value,
            data,
            padding.PSS(mgf=padding.MGF1(hash_algorithm), salt_length=hash_algorithm.digest_size),
            hash_algorithm,
        )
    except InvalidSignature:
        return SignatureVerification(False, "signature_mismatch")
    return SignatureVerification(True)
