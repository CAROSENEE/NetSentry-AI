from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.alerts import SEV_ORDER, filtered
from app.api.dashboard import user_overview
from app.api.deps import log_system, require_admin
from app.database.session import get_db
from app.models.models import Alert, Analysis, SystemLog, User
from app.schemas.schemas import AdminUserOut, AlertOut, AnalysisListItem, LogOut, RoleIn

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)])


@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    ov = user_overview(db, None)
    ov["total_users"] = db.scalar(select(func.count()).select_from(User)) or 0
    ov["active_users"] = db.scalar(select(func.count()).select_from(User).where(User.is_active.is_(True))) or 0
    ov["users_by_role"] = dict(db.execute(select(User.role, func.count()).group_by(User.role)).all())
    ov["analyses_by_source"] = dict(db.execute(select(Analysis.source_type, func.count()).group_by(Analysis.source_type)).all())
    return ov


@router.get("/users", response_model=list[AdminUserOut])
def users(db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Analysis.user_id, func.count()).group_by(Analysis.user_id)).all())
    return [AdminUserOut.model_validate(u).model_copy(update={"analysis_count": counts.get(u.id, 0)})
            for u in db.scalars(select(User).order_by(User.created_at.desc())).all()]


def _target(db: Session, admin: User, user_id: int) -> User:
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found.")
    if u.id == admin.id:
        raise HTTPException(400, "You cannot change your own role or status.")
    return u


@router.patch("/users/{user_id}/role", response_model=AdminUserOut)
def set_role(user_id: int, body: RoleIn, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _target(db, admin, user_id)
    u.role = body.role
    db.commit()
    log_system(db, admin, "role_change", f"{u.username} -> {body.role}", "warning")
    return AdminUserOut.model_validate(u)


@router.patch("/users/{user_id}/active", response_model=AdminUserOut)
def set_active(user_id: int, active: bool, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _target(db, admin, user_id)
    u.is_active = active
    db.commit()
    log_system(db, admin, "user_status", f"{u.username} {'activated' if active else 'deactivated'}", "warning")
    return AdminUserOut.model_validate(u)


@router.get("/analyses")
def analyses(limit: int = Query(30, ge=1, le=200), db: Session = Depends(get_db)):
    rows = db.execute(select(Analysis, User.username).join(User, User.id == Analysis.user_id).order_by(Analysis.created_at.desc()).limit(limit)).all()
    return [{**AnalysisListItem.model_validate(a).model_dump(mode="json"), "username": name} for a, name in rows]


@router.get("/alerts")
def alerts(severity: str | None = Query(None, pattern="^(Critical|High|Medium|Low)$"), status: str | None = Query(None, pattern="^(New|Investigating|Resolved|False Positive)$"),
           limit: int = Query(40, ge=1, le=200), db: Session = Depends(get_db)):
    q = filtered(select(Alert, User.username).join(User, User.id == Alert.user_id), severity, status, None, None, None, None, None)
    rows = db.execute(q.order_by(SEV_ORDER, Alert.timestamp.desc()).limit(limit)).all()
    return [{**AlertOut.model_validate(a).model_dump(mode="json"), "username": name} for a, name in rows]


@router.get("/logs", response_model=list[LogOut])
def logs(limit: int = Query(60, ge=1, le=300), level: str | None = Query(None, pattern="^(info|warning)$"), db: Session = Depends(get_db)):
    q = select(SystemLog)
    if level:
        q = q.where(SystemLog.level == level)
    return db.scalars(q.order_by(SystemLog.created_at.desc(), SystemLog.id.desc()).limit(limit)).all()
