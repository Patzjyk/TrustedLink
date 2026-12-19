from fastapi import APIRouter

from backend.app.api.v1.endpoints import health, links, transparency

api_router = APIRouter()

api_router.include_router(health.router, tags=["Health"])
api_router.include_router(links.router)
api_router.include_router(transparency.router)
