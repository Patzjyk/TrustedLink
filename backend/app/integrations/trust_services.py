"""External eIDAS trust services used to make a signature verifiable for the long term.

* time-stamping authority (RFC 3161), ideally a qualified TSA from an EU Trusted List;
* the certificate issuer's OCSP responder and CA certificate (AIA URLs in the certificate).

None of these is operated by TrustedLink. Their answers are signed by the
trust service providers and are embedded in the JAdES file, so they can be
checked later without contacting TrustedLink.
"""
from functools import lru_cache

import httpx2 as httpx

from backend.app.core.config import settings
from backend.app.services import revocation, timestamp


class TrustServices:
    def __init__(self, tsa_url: str, http_client: httpx.Client | None = None):
        self.tsa_url = tsa_url
        self._http = http_client or httpx.Client(timeout=15.0, follow_redirects=True)

    def _post(self, url: str, body: bytes, content_type: str) -> bytes:
        try:
            response = self._http.post(url, content=body, headers={"Content-Type": content_type})
        except httpx.HTTPError:
            raise timestamp.TimestampError("trust_service_unavailable")
        if response.status_code != 200:
            raise timestamp.TimestampError("trust_service_error")
        return response.content

    def timestamp(self, data: bytes) -> bytes:
        """Return a verified RFC 3161 time-stamp token over *data*."""
        request, nonce = timestamp.build_request(data)
        return timestamp.parse_response(self._post(self.tsa_url, request, "application/timestamp-query"), data, nonce)

    def issuer_certificate(self, certificate_der: bytes) -> bytes:
        url = revocation.issuer_url(certificate_der)
        try:
            response = self._http.get(url)
        except httpx.HTTPError:
            raise revocation.RevocationError("issuer_unavailable")
        if response.status_code != 200:
            raise revocation.RevocationError("issuer_unavailable")
        return revocation.load_certificate_any(response.content)

    def ocsp(self, certificate_der: bytes, issuer_der: bytes) -> bytes:
        """Return an OCSP response (verified, status good) for *certificate_der*."""
        try:
            body = self._post(revocation.ocsp_url(certificate_der), revocation.build_request(certificate_der, issuer_der),
                              "application/ocsp-request")
        except timestamp.TimestampError as error:
            raise revocation.RevocationError(error.reason)
        info = revocation.verify_response(body, certificate_der, issuer_der)
        if info.status != "good":
            raise revocation.RevocationError(f"certificate_{info.status}")
        return body


@lru_cache
def _default() -> TrustServices:
    return TrustServices(settings.TSA_URL)


def get_trust_services() -> TrustServices | None:
    """FastAPI dependency; None disables augmentation (signatures stay at level B-B)."""
    return _default() if settings.TSA_URL else None
