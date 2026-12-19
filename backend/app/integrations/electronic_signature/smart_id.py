"""Smart-ID implementation of the Trust Abstraction Layer (RP API v3).

Flow used by TrustedLink (notification-based, RAW_DIGEST_SIGNATURE):

1. POST {base}/signature/certificate-choice/notification/etsi/PNO{country}-{identifier}
   The signer confirms in the app which qualified account to use. The session
   result contains the signing certificate and the account's documentNumber.
   The certificate is needed before signing because the JAdES protected
   header references it (x5t#S256, x5c).
2. POST {base}/signature/notification/document/{documentNumber}
   with the SHA-512 digest of the JWS signing input. The app first shows the
   confirmation message (displayText200, containing the destination URL) and
   only then asks for PIN2. Smart-ID returns a session ID and a 4-digit
   verification code, which TrustedLink shows to the signer.
3. GET {base}/session/{sessionID}?timeoutMs=...  (long polling, both sessions)
   returns RUNNING, or COMPLETE with an end result.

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
    CertificateChoiceResult,
    SigningResult,
    SigningSession,
    SigningStatus,
)

SIGNATURE_PROTOCOL = "RAW_DIGEST_SIGNATURE"
SIGNATURE_ALGORITHM = "rsassa-pss"
HASH_ALGORITHM = "SHA-512"
CERTIFICATE_LEVEL = "QUALIFIED"
MAX_DISPLAY_TEXT = 60  # limit of the displayTextAndPIN interaction


def _display(text: str) -> str:
    """Smart-ID answers 400 "Invalid user interaction" to newlines; collapse all whitespace."""
    return " ".join(text.split())
MAX_CONFIRMATION_TEXT = 200  # limit of the confirmationMessage interaction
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

    def start_certificate_choice(self, signer: SignerIdentity) -> str:
        if signer.country not in SUPPORTED_COUNTRIES:
            raise SignatureProviderError("unsupported_country", "Smart-ID is not available in this country.")
        body = {
            "relyingPartyUUID": self._rp_uuid,
            "relyingPartyName": self._rp_name,
            "certificateLevel": CERTIFICATE_LEVEL,
        }
        semantics_identifier = f"PNO{signer.country}-{signer.identifier}"
        response = self._request(
            "POST", f"/signature/certificate-choice/notification/etsi/{semantics_identifier}", json=body
        )
        session_id = response.get("sessionID")
        if not isinstance(session_id, str) or not session_id:
            raise SignatureProviderError("invalid_response", "Smart-ID response has no session ID.")
        return session_id

    def get_certificate_choice(self, session_id: str, wait_seconds: float = 0) -> CertificateChoiceResult:
        status = self._session_status(session_id, wait_seconds)
        if status is None:
            return CertificateChoiceResult(SigningStatus.FAILED, failure_reason="session_not_found")
        if status.get("state") == "RUNNING":
            return CertificateChoiceResult(SigningStatus.RUNNING)
        result = status.get("result") or {}
        if result.get("endResult") != "OK":
            return CertificateChoiceResult(SigningStatus.FAILED, failure_reason=str(result.get("endResult") or "unknown").lower())
        document_number = result.get("documentNumber")
        cert = status.get("cert") or {}
        try:
            certificate_der = base64.b64decode(cert["value"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise SignatureProviderError("invalid_response", "Smart-ID response has no valid certificate.")
        if not isinstance(document_number, str) or not re.fullmatch(r"[0-9A-Za-z-]{1,64}", document_number):
            raise SignatureProviderError("invalid_response", "Smart-ID response has no valid document number.")
        return CertificateChoiceResult(
            SigningStatus.COMPLETED,
            certificate_der=certificate_der,
            certificate_level=cert.get("certificateLevel"),
            account=document_number,
        )

    def start_signing(self, account: str, data: bytes, confirmation_text: str, short_text: str) -> SigningSession:
        if not data:
            raise ValueError("Data to be signed must not be empty.")
        if not re.fullmatch(r"[0-9A-Za-z-]{1,64}", account):
            raise ValueError("Invalid Smart-ID document number.")

        digest = hashlib.sha512(data).digest()
        # In order of preference: the app shows the full confirmation text
        # (with the destination URL) before PIN2; older apps fall back to 60 chars.
        interactions = [
            {"type": "confirmationMessage", "displayText200": _display(confirmation_text)[:MAX_CONFIRMATION_TEXT]},
            {"type": "displayTextAndPIN", "displayText60": _display(short_text)[:MAX_DISPLAY_TEXT]},
        ]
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
        response = self._request("POST", f"/signature/notification/document/{account}", json=body)

        session_id = response.get("sessionID")
        vc = response.get("vc") or {}
        if not isinstance(session_id, str) or not session_id:
            raise SignatureProviderError("invalid_response", "Smart-ID response has no session ID.")
        if vc.get("type") != "numeric4" or not re.fullmatch(r"[0-9]{4}", str(vc.get("value", ""))):
            raise SignatureProviderError("invalid_response", "Smart-ID response has an invalid verification code.")
        return SigningSession(session_id=session_id, verification_code=vc["value"])

    # ----------------------------------------------------------------- status

    def _session_status(self, session_id: str, wait_seconds: float) -> dict | None:
        if not re.fullmatch(r"[0-9A-Za-z-]{1,64}", session_id):
            raise ValueError("Invalid session ID.")
        timeout_ms = int(max(0, min(wait_seconds, MAX_WAIT_SECONDS)) * 1000)
        params = {"timeoutMs": timeout_ms} if timeout_ms >= 1000 else None
        try:
            status = self._request("GET", f"/session/{session_id}", params=params)
        except SignerNotFoundError:
            # 404 on the session endpoint means the session does not exist (or has expired)
            return None
        if status.get("state") not in ("RUNNING", "COMPLETE"):
            raise SignatureProviderError("invalid_response", "Smart-ID returned an unknown session state.")
        return status

    def get_result(self, session_id: str, wait_seconds: float = 0) -> SigningResult:
        status = self._session_status(session_id, wait_seconds)
        if status is None:
            return SigningResult(SigningStatus.FAILED, failure_reason="session_not_found")
        if status["state"] == "RUNNING":
            return SigningResult(SigningStatus.RUNNING)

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
