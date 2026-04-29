from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.auth.routes import router as auth_router
from app.routes.dashboard import router as dashboard_router
from app.routes.events import router as events_router
from app.routes.import_data import router as import_data_router
from app.routes.logs import router as logs_router
from app.routes.external_api import router as external_api_router
from app.routes.users import router as users_router

app = FastAPI(title="AI Cyber Defense Platform")

app.add_middleware(
    SessionMiddleware,
    secret_key="ai_cyber_defense_secret_key"
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")

app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(events_router)
app.include_router(import_data_router)
app.include_router(logs_router)
app.include_router(external_api_router)
app.include_router(users_router)
