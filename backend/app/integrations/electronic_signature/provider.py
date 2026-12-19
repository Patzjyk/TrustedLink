"""Trust Abstraction Layer: common interface for electronic signature providers.

The rest of TrustedLink works only with the types defined here. Each concrete
provider (Smart-ID now; Mobile-ID, ID-card or other national eID schemes in
the future) implements SignatureProvider and translates its own API into
these types. Adding a provider therefore does not require changes to the
link, verification or presentation logic.
"""
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum


class SignatureProviderError(Exception):
    """The provider could not process the request (network error, bad response, ...)."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason
        self.message = message


class SignerNotFoundError(SignatureProviderError):
    """The provider has no usable signing account for the given person."""

    def __init__(self, message: str = "No suitable signing account was found for this person."):
        super().__init__("signer_not_found", message)


_IDENTIFIER_PATTERN = re.compile(r"^[0-9A-Za-z-]{6,30}$")


@dataclass(frozen=True)
class SignerIdentity:
    """Identifies the person who is asked to sign, e.g. country EE + personal code."""

    country: str
    identifier: str

    def __post_init__(self):
        country = self.country.strip().upper()
        identifier = self.identifier.strip()
        if not re.fullmatch(r"[A-Z]{2}", country):
            raise ValueError("Country must be a two-letter ISO 3166 code.")
        if not _IDENTIFIER_PATTERN.fullmatch(identifier):
            raise ValueError("Personal identifier has an invalid format.")
        object.__setattr__(self, "country", country)
        object.__setattr__(self, "identifier", identifier)


@dataclass(frozen=True)
class SigningSession:
    """A signing process started at the provider."""

    session_id: str
    verification_code: str  # shown to the signer, who compares it with the app


class SigningStatus(str, Enum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class SignatureData:
    """Everything needed to verify a signature later, independent of the provider."""

    signature_value: bytes
    signature_algorithm: str  # e.g. "rsassa-pss"
    algorithm_parameters: dict = field(default_factory=dict)
    certificate_der: bytes = b""
    certificate_level: str | None = None  # e.g. "QUALIFIED" as reported by the provider


@dataclass(frozen=True)
class CertificateChoiceResult:
    """Result of asking the signer which signing certificate (account) to use.

    The certificate must be known BEFORE signing, because an AdES signature
    (JAdES) protects a reference to the signing certificate inside the signed
    data (ETSI TS 119 182-1, x5t#S256).
    """

    status: "SigningStatus"
    certificate_der: bytes = b""
    certificate_level: str | None = None
    account: str | None = None  # provider account that owns the certificate, e.g. Smart-ID documentNumber
    failure_reason: str | None = None


@dataclass(frozen=True)
class SigningResult:
    status: SigningStatus
    signature: SignatureData | None = None
    failure_reason: str | None = None  # e.g. "user_refused", "timeout"


class SignatureProvider(ABC):
    """Interface every electronic signature provider must implement."""

    #: short machine-readable provider name stored with each signature, e.g. "smart_id"
    name: str

    @abstractmethod
    def start_certificate_choice(self, signer: SignerIdentity) -> str:
        """Ask *signer* to choose the signing certificate. Returns a session ID."""

    @abstractmethod
    def get_certificate_choice(self, session_id: str, wait_seconds: float = 0) -> CertificateChoiceResult:
        """Return the state of a certificate choice session."""

    @abstractmethod
    def start_signing(self, account: str, data: bytes, confirmation_text: str, short_text: str) -> SigningSession:
        """Ask the owner of *account* (from the certificate choice) to sign *data*.

        *confirmation_text* (max 200 characters) is shown to the signer before
        the PIN is entered, so the signer sees WHAT is signed (the destination
        URL) on the trusted device; *short_text* (max 60) is a fallback for
        apps that cannot show the longer text.
        """

    @abstractmethod
    def get_result(self, session_id: str, wait_seconds: float = 0) -> SigningResult:
        """Return the current state of a signing session.

        The provider may wait up to *wait_seconds* for the session to finish.
        """
