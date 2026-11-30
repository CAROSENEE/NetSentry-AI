import logging
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("netsentry")
BASE_DIR = Path(__file__).resolve().parents[3]  # NetSentry-AI/


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60
    database_url: str = "sqlite:///./netsentry.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    admin_email: str = ""
    admin_username: str = "admin"
    admin_password: str = ""

    max_upload_mb: int = 25
    max_packets: int = 200_000
    analysis_timeout_seconds: int = 60
    max_concurrent_analyses: int = 2
    max_flows: int = 100_000

    live_capture_enabled: bool = False
    live_allowed_interfaces: str = ""
    max_live_seconds: int = 60

    model_path: Path = Field(default=BASE_DIR / "trained_models" / "netsentry_model.joblib")
    model_meta_path: Path = Field(default=BASE_DIR / "trained_models" / "model_meta.json")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def live_interfaces(self) -> list[str]:
        return [i.strip() for i in self.live_allowed_interfaces.split(",") if i.strip()]


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if not s.jwt_secret:
        s.jwt_secret = secrets.token_urlsafe(48)
        logger.warning("JWT_SECRET is not set - using a temporary secret; logins reset on restart.")
    return s
