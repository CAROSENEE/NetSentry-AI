import os
import tempfile

_tmp = tempfile.mkdtemp()
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_tmp}/test.db", "JWT_SECRET": "test-secret-not-for-production-use-1234567890",
    "ADMIN_EMAIL": "admin@test.com", "ADMIN_PASSWORD": "AdminPass123", "MODEL_PATH": f"{_tmp}/none.joblib",
    "MODEL_META_PATH": f"{_tmp}/none.json", "MAX_UPLOAD_MB": "1", "MAX_PACKETS": "5000", "LIVE_CAPTURE_ENABLED": "false",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.rate_limit import reset_rate_limits  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _reset_limits():
    reset_rate_limits()


def make_user(client, name="alice"):
    r = client.post("/api/auth/register", json={"email": f"{name}@test.com", "username": name, "password": "Passw0rd123"})
    if r.status_code == 409:
        r = client.post("/api/auth/login", json={"email": f"{name}@test.com", "password": "Passw0rd123"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, r.json()["user"]["id"]


@pytest.fixture
def auth(client):
    return make_user(client, "alice")[0]


@pytest.fixture
def admin(client):
    r = client.post("/api/auth/login", json={"email": "admin@test.com", "password": "AdminPass123"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
