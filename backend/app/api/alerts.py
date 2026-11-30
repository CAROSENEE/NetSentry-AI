from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_system, require_writer
from app.database.session import get_db
from app.models.models import Alert, User
from app.schemas.schemas import AlertListOut, AlertOut, AlertPatch

router = APIRouter(prefix="/api/alerts", tags=["alerts"])
SEV_ORDER = case({"Critical": 0, "High": 1, "Medium": 2, "Low": 3}, value=Alert.severity, else_=9)


def filtered(q, severity, status, category, source_type, analysis_id, method, search):
    if severity: q = q.where(Alert.severity == severity)
    if status: q = q.where(Alert.status == status)
    if category: q = q.where(Alert.category == category)
    if source_type: q = q.where(Alert.source_type == source_type)
    if analysis_id: q = q.where(Alert.analysis_id == analysis_id)
    if method: q = q.where(Alert.detection_method == method)
    if search:
        like = f"%{search.replace('%', '').replace('_', '')}%"
        q = q.where(or_(Alert.src_ip.ilike(like), Alert.dst_ip.ilike(like), Alert.event_id.ilike(like), Alert.reason.ilike(like)))
    return q


@router.get("", response_model=AlertListOut)
def list_alerts(
    severity: str | None = Query(None, pattern="^(Critical|High|Medium|Low)$"),
    status: str | None = Query(None, pattern="^(New|Investigating|Resolved|False Positive)$"),
    category: str | None = Query(None, max_length=40),
    source_type: str | None = Query(None, pattern="^(pcap|live|simulated)$"),
    method: str | None = Query(None, pattern="^(rule|ml)$"),
    analysis_id: int | None = None, search: str | None = Query(None, max_length=200),
    sort: str = Query("severity", pattern="^(severity|newest)$"),
    skip: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=200),
    user: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    q = filtered(select(Alert).where(Alert.user_id == user.id), severity, status, category, source_type, analysis_id, method, search)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    order = (SEV_ORDER, Alert.timestamp.desc()) if sort == "severity" else (Alert.timestamp.desc(), Alert.id.desc())
    return {"items": db.scalars(q.order_by(*order).offset(skip).limit(limit)).all(), "total": total}


def _get(db: Session, user: User, alert_id: int) -> Alert:
    a = db.get(Alert, alert_id)
    if not a or (a.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Alert not found.")
    return a


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _get(db, user, alert_id)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_status(alert_id: int, body: AlertPatch, user: User = Depends(require_writer), db: Session = Depends(get_db)):
    a = _get(db, user, alert_id)
    old, a.status = a.status, body.status
    db.commit()
    db.refresh(a)
    log_system(db, user, "alert_status", f"{a.event_id}: {old} -> {a.status}")
    return a
