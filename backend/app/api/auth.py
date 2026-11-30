from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_system
from app.core.rate_limit import rate_limit
from app.core.security import create_access_token, hash_password, verify_password
from app.database.session import get_db
from app.models.models import User
from app.schemas.schemas import LoginIn, RegisterIn, TokenOut, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])
_DUMMY = hash_password("dummy-password-1")


@router.post("/register", response_model=TokenOut, status_code=201, dependencies=[Depends(rate_limit("register", 10, 3600))])
def register(data: RegisterIn, db: Session = Depends(get_db)):
    if db.scalar(select(User).where(func.lower(User.email) == data.email.lower())):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists.")
    if db.scalar(select(User).where(func.lower(User.username) == data.username.lower())):
        raise HTTPException(status.HTTP_409_CONFLICT, "This username is taken.")
    user = User(email=data.email.lower(), username=data.username, password_hash=hash_password(data.password), role="analyst")
    db.add(user)
    db.commit()
    db.refresh(user)
    log_system(db, user, "register", "New account created")
    return TokenOut(access_token=create_access_token(str(user.id)), user=user)


@router.post("/login", response_model=TokenOut, dependencies=[Depends(rate_limit("login", 10, 300))])
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(func.lower(User.email) == data.email.lower()))
    ok = verify_password(data.password, user.password_hash if user else _DUMMY)
    if not user or not ok or not user.is_active:
        log_system(db, None, "login_failed", "Failed sign-in attempt", "warning")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password.")
    log_system(db, user, "login", "Signed in")
    return TokenOut(access_token=create_access_token(str(user.id)), user=user)


@router.post("/logout")
def logout(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """JWTs are stateless: the client discards its token. This records the event."""
    log_system(db, user, "logout", "Signed out")
    return {"detail": "Logged out."}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
