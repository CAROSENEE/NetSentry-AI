from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.detection.rules import ATTACK_CATEGORIES, describe_rules
from app.ml.inference import model_status
from app.models.models import Alert, Analysis, User, utcnow
from app.schemas.schemas import AlertOut

router = APIRouter(prefix="/api", tags=["dashboard"])
SEVS = ["Critical", "High", "Medium", "Low"]


def user_overview(db: Session, user_id: int | None, source_type: str | None = None, days: int = 14) -> dict:
    aq, lq = select(Analysis), select(Alert)
    if user_id is not None:
        aq, lq = aq.where(Analysis.user_id == user_id), lq.where(Alert.user_id == user_id)
    if source_type:
        aq, lq = aq.where(Analysis.source_type == source_type), lq.where(Alert.source_type == source_type)
    asub, lsub = aq.subquery(), lq.subquery()
    tot = db.execute(select(func.count(), func.coalesce(func.sum(asub.c.total_packets), 0), func.coalesce(func.sum(asub.c.total_bytes), 0),
                            func.coalesce(func.sum(asub.c.normal_packets), 0), func.coalesce(func.sum(asub.c.suspicious_packets), 0),
                            func.coalesce(func.sum(asub.c.attack_packets), 0))).one()
    by_cat = dict(db.execute(select(lsub.c.category, func.count()).group_by(lsub.c.category)).all())
    by_sev = {s: 0 for s in SEVS} | dict(db.execute(select(lsub.c.severity, func.count()).group_by(lsub.c.severity)).all())
    by_status = dict(db.execute(select(lsub.c.status, func.count()).group_by(lsub.c.status)).all())
    by_rule = dict(db.execute(select(lsub.c.rule_id, func.count()).group_by(lsub.c.rule_id)).all())
    by_method = dict(db.execute(select(lsub.c.detection_method, func.count()).group_by(lsub.c.detection_method)).all())
    protocols: Counter = Counter()
    for (s,) in db.execute(select(asub.c.summary)):
        protocols.update(s.get("protocols", {}))
    since = utcnow().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    daily = {(since + timedelta(days=i)).date().isoformat(): {"date": (since + timedelta(days=i)).date().isoformat(), "alerts": 0, "analyses": 0} for i in range(days)}
    for (ts,) in db.execute(select(lsub.c.created_at).where(lsub.c.created_at >= since)):
        daily[ts.date().isoformat()]["alerts"] += 1
    for (ts,) in db.execute(select(asub.c.created_at).where(asub.c.created_at >= since)):
        daily[ts.date().isoformat()]["analyses"] += 1
    latest = db.scalars(aq.order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(1)).first()
    recent = db.scalars(lq.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(8)).all()
    attack_alerts = sum(n for c, n in by_cat.items() if c in ATTACK_CATEGORIES)
    return {
        "analyses": tot[0], "total_packets": int(tot[1]), "total_bytes": int(tot[2]), "normal_packets": int(tot[3]),
        "suspicious_packets": int(tot[4]), "attack_packets": int(tot[5]), "detected_attacks": attack_alerts,
        "total_alerts": sum(by_cat.values()), "by_category": by_cat, "by_severity": by_sev, "by_status": by_status,
        "by_rule": by_rule, "by_method": by_method, "protocols": dict(protocols.most_common()), "daily": list(daily.values()),
        "latest": ({"id": latest.id, "title": latest.title, "source_type": latest.source_type, "timeline": latest.summary.get("timeline", []),
                    "bucket_seconds": latest.summary.get("bucket_seconds", 1), "created_at": latest.created_at.isoformat() + "Z"} if latest else None),
        "recent_alerts": [AlertOut.model_validate(a) for a in recent],
    }


@router.get("/dashboard/summary")
def summary(source_type: str | None = Query(None, pattern="^(pcap|live|simulated)$"), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return user_overview(db, user.id, source_type)


@router.get("/detection/overview")
def detection_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ov = user_overview(db, user.id)
    return {"rules": describe_rules(), "engine": model_status(), "alerts_by_rule": ov["by_rule"], "alerts_by_method": ov["by_method"]}
