from fastapi import APIRouter

from app.api.routes import integration
from app.api.routes.integration.confluence_gateway import router as gateway_router
from app.api.routes.integration.confluence_governance import router as governance_router
from app.api.routes.integration.confluence_risk import router as risk_router
from app.api.routes.integration.connections import integrations_router

api_router = APIRouter()
api_router.include_router(integration.atlassian_router)
api_router.include_router(integrations_router)
api_router.include_router(gateway_router)
api_router.include_router(governance_router)
api_router.include_router(risk_router)
