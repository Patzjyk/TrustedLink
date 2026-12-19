"""Raise a link's JAdES signature from baseline B to T and LT.

B-T: an RFC 3161 time-stamp over the signature from an external TSA.
LT : the issuer certificate, the TSA certificates and an OCSP response from the
     certificate issuer are embedded, so the file can be validated offline
     long after the certificates have expired or the service has gone.

The OCSP response is requested AFTER the time-stamp, so it shows the
certificate status after the proven signing time.

Failures never invalidate a link: it stays at the level reached and can be
augmented later (python -m backend.app.tasks.augment_signatures).
"""
import base64
import json
import logging

from sqlalchemy.orm import Session

from backend.app.integrations.trust_services import TrustServices
from backend.app.models import Signature
from backend.app.services import jades, timestamp
from backend.app.services.revocation import RevocationError

log = logging.getLogger(__name__)


def augment(db: Session, signature: Signature, services: TrustServices) -> str:
    """Augment *signature* as far as possible and return the reached level."""
    if signature.signature_format != "jades" or not signature.jades:
        return "none"
    document = json.loads(signature.jades)
    try:
        if jades.level(document) == "B-B":
            token = services.timestamp(jades.timestamp_input(document))
            document = jades.add_signature_timestamp(document, token)
            _save(db, signature, document)

        if jades.level(document) == "B-T":
            token = _token(document)
            info = timestamp.verify_token(token, jades.timestamp_input(document))
            issuer = services.issuer_certificate(signature.certificate)
            ocsp_response = services.ocsp(signature.certificate, issuer)
            tsa_chain = list(info.certificates_der)
            try:
                tsa_chain.append(services.issuer_certificate(info.tsa_certificate_der))
            except RevocationError:
                pass  # TSA token usually carries its chain; the issuer download is best effort
            certificates = _unique([issuer, info.tsa_certificate_der, *tsa_chain])
            responses = [ocsp_response, *_tsa_ocsp(services, info.tsa_certificate_der, certificates)]
            document = jades.add_validation_data(document, certificates, responses)
            _save(db, signature, document)
    except RevocationError as error:
        if error.reason == "certificate_revoked":
            # The issuer says the certificate is revoked: the link must not be used.
            signature.link.is_active = False
            db.commit()
        log.warning("Signature of link %s stays at %s: %s", signature.link_id, jades.level(document), error.reason)
    except timestamp.TimestampError as error:
        log.warning("Signature of link %s stays at %s: %s", signature.link_id, jades.level(document), error.reason)
    return jades.level(document)


def _token(document: dict) -> bytes:
    for item in jades.unsigned_properties(document):
        if "sigTst" in item:
            return base64.b64decode(item["sigTst"]["tstTokens"][0]["val"])
    raise timestamp.TimestampError("missing_timestamp")


def _tsa_ocsp(services: TrustServices, tsa_der: bytes, certificates: list[bytes]) -> list[bytes]:
    """Best effort: the TSA certificate's own status, so validators reach level LT for it too."""
    from cryptography import x509
    tsa = x509.load_der_x509_certificate(tsa_der)
    for der in certificates:
        candidate = x509.load_der_x509_certificate(der)
        if der != tsa_der and candidate.subject == tsa.issuer:
            try:
                return [services.ocsp(tsa_der, der)]
            except (RevocationError, timestamp.TimestampError):
                return []
    return []


def _unique(items: list[bytes]) -> list[bytes]:
    seen, result = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _save(db: Session, signature: Signature, document: dict) -> None:
    signature.jades = jades.dumps(document)
    signature.jades_level = jades.level(document)
    db.commit()
