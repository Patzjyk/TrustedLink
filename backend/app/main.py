from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

from backend.app.core.config import settings
from backend.app.api.v1.router import api_router
from backend.app.api.v1.endpoints import redirect


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Start loading the EU trusted lists in the background (non-blocking).
    from backend.app.services import trust_anchors
    trust_anchors.current()
    yield


app = FastAPI(
    lifespan=lifespan,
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
    if settings.DEMO_MODE:
        from fastapi.responses import RedirectResponse
        return RedirectResponse("/demo")
    return {
        "message": "Welcome to TrustedLink API",
        "status": "running"
    }


app.include_router(api_router, prefix="/api/v1")


if settings.DEMO_MODE:
    from backend.app.demo.setup import enable_demo
    enable_demo(app)

# Public short-link routes (/{code}) must be registered last,
# so that they do not shadow /docs, /api/v1/... and other routes.
app.include_router(redirect.router)


def custom_openapi():
    """OpenAPI schema without the generic 422 response on the public HTML routes.

    Those routes never return 422: an invalid short code gets the normal
    "not found" page instead.
    """
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
    for path in ("/{short_code}", "/{short_code}/go"):
        schema["paths"][path]["get"]["responses"].pop("422", None)
    app.openapi_schema = schema
    return schema


app.openapi = custom_openapi
