"""Smart-ID implementation of the Trust Abstraction Layer (RP API v3).

Flow used by TrustedLink (notification-based signature, RAW_DIGEST_SIGNATURE):

1. POST {base}/signature/notification/etsi/PNO{country}-{identifier}
   with the SHA-512 digest of the data to be signed. Smart-ID sends a push
   notification to the signer's app and returns a session ID and a 4-digit
   verification code, which TrustedLink shows to the signer.
2. GET {base}/session/{sessionID}?timeoutMs=...  (long polling)
   returns RUNNING, or COMPLETE with an end result. On success the response
   contains the RSASSA-PSS signature value and the signer's certificate.

The signature itself is verified independently in
backend.app.services.signature_service; this module only talks to Smart-ID.
"""
import base64
import hashlib
import json
import re

import httpx2 as httpx

from backend.app.integrations.electronic_signature.provider import (
    SignatureData,
    SignatureProvider,
    SignatureProviderError,
    SignerIdentity,
    SignerNotFoundError,
    SigningResult,
    SigningSession,
    SigningStatus,
)

SIGNATURE_PROTOCOL = "RAW_DIGEST_SIGNATURE"
SIGNATURE_ALGORITHM = "rsassa-pss"
HASH_ALGORITHM = "SHA-512"
CERTIFICATE_LEVEL = "QUALIFIED"
MAX_DISPLAY_TEXT = 60  # limit of the displayTextAndPIN interaction
MAX_WAIT_SECONDS = 120
SUPPORTED_COUNTRIES = {"EE", "LV", "LT", "BE"}  # BE is available in the DEMO environment

# HTTP status codes with a special meaning in the Smart-ID RP API
_HTTP_ERRORS = {
    400: ("bad_request", "Smart-ID rejected the request."),
    401: ("relying_party_error", "Smart-ID relying party credentials were rejected."),
    403: ("relying_party_error", "The relying party is not allowed to make this request."),
    471: ("no_suitable_account", "The person has no qualified Smart-ID account."),
    472: ("signer_action_required", "The person must open the Smart-ID app or self-service portal."),
    480: ("client_outdated", "This Smart-ID API version is no longer supported."),
    580: ("provider_maintenance", "Smart-ID is under maintenance. Please try again later."),
}


class SmartIdProvider(SignatureProvider):
    name = "smart_id"

    def __init__(
        self,
        base_url: str,
        relying_party_uuid: str,
        relying_party_name: str,
        http_client: httpx.Client | None = None,
    ):
        self._base_url = base_url.rstrip("/")
        self._rp_uuid = relying_party_uuid
        self._rp_name = relying_party_name
        self._http = http_client or httpx.Client(timeout=httpx.Timeout(10.0, read=MAX_WAIT_SECONDS + 10))

    # ------------------------------------------------------------------ start

    def start_signing(self, signer: SignerIdentity, data: bytes, display_text: str) -> SigningSession:
        if signer.country not in SUPPORTED_COUNTRIES:
            raise SignatureProviderError("unsupported_country", "Smart-ID is not available in this country.")
        if not data:
            raise ValueError("Data to be signed must not be empty.")

        digest = hashlib.sha512(data).digest()
        interactions = [{"type": "displayTextAndPIN", "displayText60": display_text[:MAX_DISPLAY_TEXT]}]
        body = {
            "relyingPartyUUID": self._rp_uuid,
            "relyingPartyName": self._rp_name,
            "certificateLevel": CERTIFICATE_LEVEL,
            "signatureProtocol": SIGNATURE_PROTOCOL,
            "signatureProtocolParameters": {
                "digest": base64.b64encode(digest).decode("ascii"),
                "signatureAlgorithm": SIGNATURE_ALGORITHM,
                "signatureAlgorithmParameters": {"hashAlgorithm": HASH_ALGORITHM},
            },
            "interactions": base64.b64encode(json.dumps(interactions).encode("utf-8")).decode("ascii"),
        }
        semantics_identifier = f"PNO{signer.country}-{signer.identifier}"
        response = self._request("POST", f"/signature/notification/etsi/{semantics_identifier}", json=body)

        session_id = response.get("sessionID")
        vc = response.get("vc") or {}
        if not isinstance(session_id, str) or not session_id:
            raise SignatureProviderError("invalid_response", "Smart-ID response has no session ID.")
        if vc.get("type") != "numeric4" or not re.fullmatch(r"[0-9]{4}", str(vc.get("value", ""))):
            raise SignatureProviderError("invalid_response", "Smart-ID response has an invalid verification code.")
        return SigningSession(session_id=session_id, verification_code=vc["value"])

    # ----------------------------------------------------------------- status

    def get_result(self, session_id: str, wait_seconds: float = 0) -> SigningResult:
        if not re.fullmatch(r"[0-9A-Za-z-]{1,64}", session_id):
            raise ValueError("Invalid session ID.")
        timeout_ms = int(max(0, min(wait_seconds, MAX_WAIT_SECONDS)) * 1000)
        params = {"timeoutMs": timeout_ms} if timeout_ms >= 1000 else None
        try:
            status = self._request("GET", f"/session/{session_id}", params=params)
        except SignerNotFoundError:
            # 404 on the session endpoint means the session does not exist (or has expired)
            return SigningResult(SigningStatus.FAILED, failure_reason="session_not_found")

        state = status.get("state")
        if state == "RUNNING":
            return SigningResult(SigningStatus.RUNNING)
        if state != "COMPLETE":
            raise SignatureProviderError("invalid_response", "Smart-ID returned an unknown session state.")

        end_result = (status.get("result") or {}).get("endResult")
        if end_result != "OK":
            reason = str(end_result or "unknown").lower()
            return SigningResult(SigningStatus.FAILED, failure_reason=reason)

        return SigningResult(SigningStatus.COMPLETED, signature=self._parse_signature(status))

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _parse_signature(status: dict) -> SignatureData:
        if status.get("signatureProtocol") != SIGNATURE_PROTOCOL:
            raise SignatureProviderError("invalid_response", "Unexpected signature protocol in Smart-ID response.")
        signature = status.get("signature") or {}
        cert = status.get("cert") or {}
        try:
            signature_value = base64.b64decode(signature["value"], validate=True)
            certificate_der = base64.b64decode(cert["value"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise SignatureProviderError("invalid_response", "Smart-ID response has no valid signature or certificate.")
        return SignatureData(
            signature_value=signature_value,
            signature_algorithm=signature.get("signatureAlgorithm", ""),
            algorithm_parameters=signature.get("signatureAlgorithmParameters") or {},
            certificate_der=certificate_der,
            certificate_level=cert.get("certificateLevel"),
        )

    def _request(self, method: str, path: str, **kwargs) -> dict:
        try:
            response = self._http.request(method, self._base_url + path, **kwargs)
        except httpx.HTTPError:
            raise SignatureProviderError("provider_unavailable", "Smart-ID service could not be reached.")

        if response.status_code == 404:
            raise SignerNotFoundError()
        if response.status_code in _HTTP_ERRORS:
            raise SignatureProviderError(*_HTTP_ERRORS[response.status_code])
        if response.status_code != 200:
            raise SignatureProviderError("provider_error", f"Smart-ID returned HTTP {response.status_code}.")
        try:
            return response.json()
        except ValueError:
            raise SignatureProviderError("invalid_response", "Smart-ID returned invalid JSON.")
