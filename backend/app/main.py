import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from app.api import admin, alerts, analyses, auth, dashboard, firewall, monitor, reports
from app.core.config import get_settings
from app.core.security import hash_password
from app.database.session import Base, SessionLocal, engine
from app.ml.inference import model_status
from app.models.models import User

logger = logging.getLogger("netsentry")
settings = get_settings()


def seed_admin():
    if not (settings.admin_email and settings.admin_password):
        return
    with SessionLocal() as db:
        if db.scalar(select(User).where(func.lower(User.email) == settings.admin_email.lower())):
            return
        db.add(User(email=settings.admin_email.lower(), username=settings.admin_username, password_hash=hash_password(settings.admin_password), role="admin"))
        db.commit()
        logger.info("Admin account created for %s", settings.admin_email)


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    seed_admin()
    yield


app = FastAPI(title="NetSentry AI", version="1.0.0", lifespan=lifespan,
              docs_url="/docs" if settings.app_env != "production" else None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=False,
                   allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
    return resp


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError):
    msgs = [f"{'.'.join(str(p) for p in e['loc'][1:])}: {e['msg']}".strip(": ") for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": "; ".join(msgs)})


@app.exception_handler(Exception)
async def unhandled(_: Request, exc: Exception):
    logger.error("Unhandled error: %s", type(exc).__name__)  # type only: never log request data
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


for r in (auth.router, analyses.router, alerts.router, dashboard.router, firewall.router, monitor.router, reports.router, admin.router):
    app.include_router(r)


@app.get("/api/health", tags=["meta"])
def health():
    return {"status": "ok", "detection": model_status()["detection_mode"]}
