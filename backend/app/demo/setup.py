"""Wire the demo: page/attack routes and, in "simulated" mode, the simulated
Smart-ID, QTSP (CA, TSA, OCSP) and trusted list from the test suite."""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.core.config import settings


def enable_demo(app: FastAPI) -> None:
    from backend.app.demo.router import router
    app.include_router(router)
    # the independent verifier (another process/port) reads the public evidence
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=["*"])

    if settings.DEMO_PROVIDER == "simulated":
        from backend.app.integrations.electronic_signature import get_signature_provider
        from backend.app.integrations.trust_services import get_trust_services
        from backend.app.services import trust_anchors
        from tests.fake_trust_services import FakeTrustServices, fake_trusted_lists
        from tests.fakes import FakeSignatureProvider, fake_ca

        provider, services = FakeSignatureProvider(), FakeTrustServices()
        app.dependency_overrides[get_signature_provider] = lambda: provider
        app.dependency_overrides[get_trust_services] = lambda: services
        settings.TRUSTED_LISTS_LOTL = ""
        trust_anchors.set_trusted_lists(fake_trusted_lists())
        # publish the simulated QTSP root so the independent verifier can use it as anchor
        root = Path(settings.LOG_SIGNING_KEY).resolve().parent / "simulated-qtsp-root.pem"
        root.parent.mkdir(parents=True, exist_ok=True)
        root.write_bytes(fake_ca()[1].public_bytes(serialization.Encoding.PEM))
