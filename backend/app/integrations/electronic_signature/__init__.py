"""Electronic signature providers (Trust Abstraction Layer)."""
from functools import lru_cache

from backend.app.core.config import settings
from backend.app.integrations.electronic_signature.provider import SignatureProvider
from backend.app.integrations.electronic_signature.smart_id import SmartIdProvider


@lru_cache
def get_signature_provider() -> SignatureProvider:
    """Return the configured signature provider.

    Only Smart-ID is implemented in the prototype. Further providers can be
    selected here, e.g. based on a configuration value or the signer's country.
    """
    return SmartIdProvider(
        base_url=settings.SMART_ID_BASE_URL,
        relying_party_uuid=settings.SMART_ID_RELYING_PARTY_UUID,
        relying_party_name=settings.SMART_ID_RELYING_PARTY_NAME,
    )
