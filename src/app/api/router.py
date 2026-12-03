from fastapi import APIRouter

from app.api.routes import integration
from app.api.routes.integration.connections import integrations_router

api_router = APIRouter()
api_router.include_router(integration.atlassian_router)
api_router.include_router(integrations_router)
