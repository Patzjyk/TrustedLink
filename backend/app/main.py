from fastapi import FastAPI

from backend.app.core.config import settings
from backend.app.api.v1.router import api_router
from backend.app.api.v1.endpoints import redirect


app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "A trusted URL shortening service with "
        "electronic signature verification and "
        "destination URL security assessment."
    ),
    version=settings.APP_VERSION
)


@app.get("/")
def root():
    return {
        "message": "Welcome to TrustedLink API",
        "status": "running"
    }


app.include_router(api_router, prefix="/api/v1")

# Public short-link routes (/{code}) must be registered last,
# so that they do not shadow /docs, /api/v1/... and other routes.
app.include_router(redirect.router)
