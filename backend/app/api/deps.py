from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.security import decode_access_token
from app.database.session import get_db
from app.models.models import SystemLog, User

bearer = HTTPBearer(auto_error=False)


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> User:
    err = HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated.", headers={"WWW-Authenticate": "Bearer"})
    if not creds:
        raise err
    sub = decode_access_token(creds.credentials)
    if not sub or not sub.isdigit():
        raise err
    user = db.get(User, int(sub))
    if not user or not user.is_active:
        raise err
    return user


def require_roles(*roles: str):
    def dep(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role does not allow this action.")
        return user
    return dep


require_writer = require_roles("admin", "analyst")  # viewers are read-only
require_admin = require_roles("admin")


def log_system(db: Session, user: User | None, action: str, detail: str = "", level: str = "info"):
    """Audit log. Never pass passwords, tokens or packet contents here."""
    db.add(SystemLog(user_id=user.id if user else None, username=user.username if user else "", action=action, detail=detail[:500], level=level))
    db.commit()
